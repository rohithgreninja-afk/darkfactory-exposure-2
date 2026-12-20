from bisect import bisect_left, bisect_right
from collections import defaultdict

from versions import in_range


class DeploymentPlanner:
    def __init__(self, fleet, deployment_id, package_bits, required_masks):
        self.fleet = fleet
        self.installed = {package: order for package, (_, order) in fleet.inventory[deployment_id].items()}
        self.signature = tuple(sorted(self.installed.items()))
        self.prior = {}
        self.prior_signature = ()
        self.prior_incoming = defaultdict(list)
        self.options = {}
        self.absent = ~sum(package_bits[package] for package in self.installed)
        self.required_masks = required_masks
        self.incoming = defaultdict(list)
        for owner, order in self.installed.items():
            for target, bounds in fleet.requirements.get((owner, order), ()):
                self.incoming[target].append((owner, bounds))

    def versions_after(self, package):
        if package not in self.options:
            versions, releases, *_ = self.fleet.release_index(package)
            index = bisect_right(versions, self.installed[package])
            self.options[package] = [
                (order, text) for order, text in releases[index:]
                if not (self.required_masks.get((package, order), 0) & self.absent)
            ]
        return self.options[package]

    def outgoing_compatible(self, package, order):
        for target, bounds in self.fleet.requirements.get((package, order), ()):
            target_order = self.prior[target][0] if target in self.prior else self.installed.get(target)
            if target_order is None or not in_range(bounds, target_order):
                return False
        return True

    def select(self, bundle):
        self.prior.update(bundle)
        self.prior_signature = tuple(sorted(self.prior.items()))
        for name, (order, _) in bundle.items():
            for target, bounds in self.fleet.requirements.get((name, order), ()):
                self.prior_incoming[target].append(bounds)

    def find_single(self, package, open_mask, release_masks, remaining, bought):
        start = stop = None
        current = [bounds for owner, bounds in self.incoming.get(package, ()) if owner not in self.prior]
        for lower, upper in (*current, *self.prior_incoming.get(package, ())):
            if lower is not None and (start is None or lower > start):
                start = lower
            if upper is not None and (stop is None or upper < stop):
                stop = upper
        if start is not None and stop is not None and start >= stop:
            return None
        releases = self.versions_after(package)
        first = 0 if start is None else bisect_left(releases, start, key=lambda choice: choice[0])
        last = len(releases) if stop is None else bisect_left(releases, stop, key=lambda choice: choice[0])
        purchased = bought.get(package, ())
        for order, text in releases[first:last]:
            if (remaining or order in purchased) and open_mask & ~release_masks[order]:
                if self.outgoing_compatible(package, order):
                    return {package: (order, text)}
        return None


def plan_with_requirements(fleet, day, slots, weight):
    ranked = []
    ranked_deployments = []
    package_masks = {}
    deployments = {}
    indexes = {}
    masks = {}
    package_bits = {package: 1 << index for index, package in enumerate(fleet.releases)}
    # The installed mask cannot contain the bit reserved for unreleased packages.
    missing = 1 << len(package_bits)
    required_masks = {
        release: sum(package_bits.get(target, missing) for target, _ in requirements)
        for release, requirements in fleet.requirements.items()
    }
    for ident, exposures in fleet.open.items():
        deployment = fleet.deployments[ident]
        if (not exposures or day % 7 not in deployment["windows"]
                or any(first <= day <= last for first, last in fleet.freezes.get(ident, ()))):
            continue
        deployments[ident] = DeploymentPlanner(fleet, ident, package_bits, required_masks)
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
        ranked_deployments.append((-max(risk for _, risk in packages.values()), ident))
        package_masks[ident] = tuple((package, mask) for package, (mask, _) in sorted(packages.items()))
    ranked.sort()
    ranked_deployments.sort()
    bought = defaultdict(set)
    upgrades = []
    outcomes = {}
    failed_at = {}
    purchases = 0
    remaining = slots
    while remaining or bought:
        made_progress = False
        for singles in (True, False):
            if not singles and (remaining == 0 or (remaining == 1 and not bought)):
                break
            if singles:
                candidates = ranked
            else:
                ordered = sorted(ranked_deployments, key=lambda item: (item[0], len(deployments[item[1]].prior), item[1]))
                candidates = ((risk, ident, None, None) for risk, ident in ordered)
            for _, ident, package, open_mask in candidates:
                planner = deployments[ident]
                if singles and (package in planner.prior or (remaining == 0 and package not in bought)):
                    continue
                target = (package, open_mask) if singles else package_masks[ident]
                key = (planner.signature, planner.prior_signature, target, purchases, singles)
                budget = min(remaining, 1) if singles else remaining
                if failed_at.get(key, -1) >= budget:
                    continue
                bundle, cost = outcomes.get(key, (None, None))
                if bundle is None or cost > budget:
                    if singles:
                        bundle = planner.find_single(package, open_mask, masks[package], budget, bought)
                    else:
                        closing = {}
                        for name, affected in target:
                            if name in planner.prior or (budget == 0 and name not in bought):
                                continue
                            options = [order for order, _ in planner.versions_after(name)
                                       if affected & ~masks[name][order] and (budget or order in bought[name])]
                            if options:
                                closing[name] = options
                        if closing:
                            assignments = fleet.dependency_search(planner.signature).find(
                                closing, planner.prior, bought, budget)
                            bundle = {name: (order, fleet.releases[name][order])
                                      for name, order in assignments.items()} if assignments else None
                        else:
                            bundle = None
                    if bundle is None:
                        failed_at[key] = budget
                    else:
                        cost = sum(order not in bought.get(name, ()) for name, (order, _) in bundle.items())
                        outcomes[key] = bundle, cost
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
                planner.select(bundle)
                made_progress = True
                if not bought and (remaining == 0 or (not singles and remaining == 1)):
                    break
            if made_progress:
                break
        if not made_progress:
            break
    return upgrades
