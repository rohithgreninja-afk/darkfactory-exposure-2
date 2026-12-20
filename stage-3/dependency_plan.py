from bisect import bisect_right
from collections import defaultdict

from versions import in_range


class DeploymentPlanner:
    def __init__(self, fleet, deployment_id):
        self.fleet = fleet
        self.installed = {package: order for package, (_, order) in fleet.inventory[deployment_id].items()}
        self.signature = tuple(sorted(self.installed.items()))
        self.prior = {}
        self.options = {}
        self.incoming = defaultdict(list)
        for owner, order in self.installed.items():
            for target, bounds in fleet.requirements.get((owner, order), ()):
                self.incoming[target].append((owner, bounds))

    def versions_after(self, package):
        if package not in self.options:
            versions, releases, *_ = self.fleet.release_index(package)
            index = bisect_right(versions, self.installed[package])
            self.options[package] = releases[index:]
        return self.options[package]

    def first_violation(self, tentative):
        final = self.prior | tentative
        for owner, (owner_order, _) in final.items():
            requirements = self.fleet.requirements.get((owner, owner_order), ())
            for target, bounds in requirements:
                target_order = final[target][0] if target in final else self.installed.get(target)
                if target_order is None or not in_range(bounds, target_order):
                    return owner, target, bounds, target_order
        for target, (target_order, _) in final.items():
            for owner, bounds in self.incoming.get(target, ()):
                if owner not in final and not in_range(bounds, target_order):
                    return owner, target, bounds, target_order
        return None

    def find(self, package, open_mask, release_masks, remaining, bought, singles):
        if package in self.prior:
            return None
        failed = set()

        def choices(name, allows, budget):
            purchased = bought.get(name, ())
            if budget == 0:
                for order in sorted(purchased):
                    if order > self.installed[name] and allows(order):
                        yield (order, self.fleet.releases[name][order]), 0
                return
            for order, text in self.versions_after(name):
                cost = int(order not in purchased)
                if allows(order):
                    yield (order, text), cost

        def extend(tentative, budget):
            violation = self.first_violation(tentative)
            if violation is None:
                return tentative
            if singles:
                return None
            state = tuple(sorted((name, order) for name, (order, _) in tentative.items()))
            if state in failed:
                return None
            failed.add(state)
            owner, target, bounds, target_order = violation
            if owner in tentative or owner in self.prior:
                if target in tentative or target in self.prior or target not in self.installed:
                    return None
                next_package = target

                def allows(order):
                    return in_range(bounds, order)
            else:
                next_package = owner

                def allows(order):
                    requirements = self.fleet.requirements.get((owner, order), ())
                    return all(need != target or in_range(span, target_order)
                               for need, span in requirements)

            for candidate, cost in choices(next_package, allows, budget):
                result = extend({**tentative, next_package: candidate}, budget - cost)
                if result is not None:
                    return result
            return None

        def closes(order):
            return open_mask & ~release_masks[order]

        for candidate, cost in choices(package, closes, remaining):
            result = extend({package: candidate}, remaining - cost)
            if result is not None:
                return result
        return None


def plan_with_requirements(fleet, day, slots, weight):
    ranked = []
    deployments = {}
    indexes = {}
    masks = {}
    for ident, exposures in fleet.open.items():
        deployment = fleet.deployments[ident]
        if (not exposures or day % 7 not in deployment["windows"]
                or any(first <= day <= last for first, last in fleet.freezes.get(ident, ()))):
            continue
        deployments[ident] = DeploymentPlanner(fleet, ident)
        packages = {}
        for advisory_id, (_, fix_by) in exposures.items():
            advisory = fleet.advisories[advisory_id]
            package = advisory["ecosystem"], advisory["package"]
            if package not in indexes:
                orders, _, indexes[package], release_masks, _ = fleet.release_index(package)
                masks[package] = dict(zip(orders, release_masks))
            risk = weight(deployment, advisory, fix_by, day)
            combined, peak_risk = packages.get(package, (0, 0))
            combined |= 1 << indexes[package][advisory_id]
            packages[package] = combined, max(peak_risk, risk)
        ranked.extend((-risk, ident, package, open_mask) for package, (open_mask, risk) in packages.items())
    ranked.sort()
    bought = defaultdict(set)
    upgrades = []
    outcomes = {}
    purchases = 0
    remaining = slots
    while remaining or bought:
        made_progress = False
        for singles in (True, False):
            for _, ident, package, open_mask in ranked:
                planner = deployments[ident]
                if package in planner.prior or (remaining == 0 and package not in bought):
                    continue
                key = (planner.signature, tuple(sorted(planner.prior.items())), package,
                       open_mask, remaining, purchases, singles)
                if key not in outcomes:
                    if len(outcomes) >= 20000:
                        outcomes.clear()
                    outcomes[key] = planner.find(package, open_mask, masks[package], remaining, bought, singles)
                bundle = outcomes[key]
                if bundle is None:
                    continue
                for name, (order, text) in sorted(bundle.items()):
                    if order not in bought.get(name, ()):
                        remaining -= 1
                        if name[0] != "plain":
                            purchases += 1
                    if name[0] != "plain":
                        bought[name].add(order)
                    upgrades.append({"deployment_id": ident, "ecosystem": name[0],
                                     "package": name[1], "version": text})
                planner.prior.update(bundle)
                made_progress = True
                if not singles or (not remaining and not bought):
                    break
            if made_progress:
                break
        if not made_progress:
            break
    return upgrades
