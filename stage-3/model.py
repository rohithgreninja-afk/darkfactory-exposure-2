import re
from bisect import bisect_left, bisect_right
from collections import OrderedDict, defaultdict
from versions import ECOSYSTEMS, in_range, version
from dependency_plan import plan_with_requirements, prepare_deployment_plan
from bundle_search import BundleSearch


ID = re.compile(r"[A-Za-z0-9_.:\-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class Failure(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.response = {"error": {"code": code, "message": message}}


def require(condition, message):
    if not condition:
        raise Failure(422, "validation_failed", message)


def missing():
    raise Failure(404, "not_found", "The requested resource was not found.")


def conflict(code, message):
    raise Failure(409, code, message)


def fields(value, required, optional=()):
    require(type(value) is dict, "Expected an object.")
    require(set(required) <= value.keys() <= set(required) | set(optional),
            "The object has missing or unknown fields.")


def integer(value, minimum, maximum=None):
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum), "Integer outside its allowed range.")


def matches(value, pattern):
    require(type(value) is str and pattern.fullmatch(value), "Invalid name, ID, or version.")


def token(value):
    require(type(value) is str and value != "", "Expected a non-empty token.")


def windows(value):
    require(type(value) is list and 1 <= len(value) <= 7, "Invalid maintenance windows.")
    for item in value:
        integer(item, 0, 6)
    require(len(value) == len(set(value)), "Maintenance windows must be distinct.")


def ecosystem(record):
    value = record.get("ecosystem", "plain")
    require(value in ECOSYSTEMS, "Unknown ecosystem.")
    return value


def package_key(record):
    return (record.get("ecosystem", "plain"), record["package"])


def validated_version(kind, value):
    try:
        return version(kind, value)
    except ValueError:
        raise Failure(422, "validation_failed", "Invalid version for this ecosystem.") from None


def bound(kind, value):
    if value is None:
        return None
    return validated_version(kind, value)


def parse_range(kind, interval):
    fields(interval, ("introduced", "fixed"))
    start, end = bound(kind, interval["introduced"]), bound(kind, interval["fixed"])
    require(start is None or end is None or start < end, "Invalid range bounds.")
    return start, end


def includes(ranges, value):
    return any(in_range(bounds, value) for bounds in ranges)


def deadline(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(deployment, advisory, fix_by, day):
    return (deployment["criticality"] * advisory["severity"]
            * (10 if exploited_by(advisory, day) else 1)
            * (5 if day > fix_by else 1))


def exploited_by(advisory, day):
    return advisory["exploited_day"] is not None and advisory["exploited_day"] <= day


def validate_reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    require(type(body["teams"]) is list and type(body["deployments"]) is list,
            "Expected lists of teams and deployments.")
    tokens = set()
    for role in ("feed", "scanner", "ops"):
        value = body[role + "_token"]
        token(value)
        require(value not in tokens, "Tokens must be distinct.")
        tokens.add(value)
    teams = set()
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        matches(team["team_id"], ID)
        token(team["token"])
        require(team["token"] not in tokens and team["team_id"] not in teams,
                "Team IDs and tokens must be distinct.")
        teams.add(team["team_id"])
        tokens.add(team["token"])
    deployments = set()
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        matches(deployment["deployment_id"], ID)
        matches(deployment["team_id"], ID)
        require(deployment["deployment_id"] not in deployments and deployment["team_id"] in teams,
                "Deployment IDs must be distinct and assigned to an existing team.")
        deployments.add(deployment["deployment_id"])
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])


BODY_FIELDS = {
    "release": (("day", "package", "version"), ("ecosystem", "requires")),
    "publish": (("day", "package", "advisory_id", "ranges", "severity", "likelihood"), ("ecosystem",)),
    "yank": (("day", "package", "version"), ("ecosystem",)),
    "freeze": (("day", "deployment_id", "from", "until"), ()),
    "exploited": (("day",), ()),
    "scan": (("day", "packages"), ()),
    "change": (("day",), ("criticality", "windows")),
    "token": (("day", "token"), ("role", "team_id")),
    "plan": (("day", "slots"), ()),
}


def validate_body(action, body):
    fields(body, *BODY_FIELDS[action])
    integer(body["day"], 0)
    if action in ("release", "publish", "yank"):
        matches(body["package"], PACKAGE)
        kind = ecosystem(body)
    if action in ("release", "yank"):
        validated_version(kind, body["version"])
        if action == "release":
            requirements = body.get("requires", [])
            require(type(requirements) is list and len(requirements) <= 10, "Invalid requirements list.")
            names = {body["package"]}
            for requirement in requirements:
                fields(requirement, ("package", "range"))
                name = requirement["package"]
                matches(name, PACKAGE)
                require(name not in names, "Requirements must name distinct other packages.")
                names.add(name)
                parse_range(kind, requirement["range"])
    elif action == "publish":
        matches(body["advisory_id"], ID)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(type(ranges) is list and 1 <= len(ranges) <= 10, "Invalid advisory ranges.")
        for interval in ranges:
            parse_range(kind, interval)
    elif action == "scan":
        require(type(body["packages"]) is list, "Expected a list of packages.")
        names = set()
        for item in body["packages"]:
            fields(item, ("package", "version"), ("ecosystem",))
            matches(item["package"], PACKAGE)
            validated_version(ecosystem(item), item["version"])
            key = package_key(item)
            require(key not in names, "A package can appear only once per ecosystem.")
            names.add(key)
    elif action == "freeze":
        matches(body["deployment_id"], ID)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif action == "change":
        require(len(body) > 1, "A deployment change requires criticality or windows.")
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif action == "token":
        require(("role" in body) != ("team_id" in body), "Specify a role or team.")
        token(body["token"])
        if "role" in body:
            require(body["role"] in ("feed", "scanner"), "Invalid role.")
        else:
            matches(body["team_id"], ID)
    elif action == "plan":
        integer(body["slots"], 0, 1000)


class Fleet:
    def __init__(self, config=None):
        self.day = 0
        self.tokens = {}
        self.current_tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.deployment_history = defaultdict(list)
        self.inventory = defaultdict(dict)
        self.package_users = defaultdict(set)
        self.releases = defaultdict(dict)
        self.requirements = {}
        self.yanked = defaultdict(set)
        self.freezes = defaultdict(list)
        self.advisories = {}
        self.package_advisories = defaultdict(dict)
        self.open = defaultdict(dict)
        self.exposure_history = defaultdict(dict)
        self.plans = set()
        self.retries = {}
        self.release_indexes = {}
        self.release_revisions = defaultdict(int)
        self.dependency_indexes = OrderedDict()
        self.summaries = {}
        self.history_floor = 0
        if config is not None:
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), config[role + "_token"])
            for team in config["teams"]:
                self.set_token(("team", team["team_id"]), team["token"])
            for deployment in config["deployments"]:
                ident = deployment["deployment_id"]
                self.deployments[ident] = {
                    **deployment, "packages": [], "last_scan_day": None
                }
                self.record_deployment(ident, 0)

    def set_token(self, caller, value):
        old = self.current_tokens.get(caller)
        if old is not None:
            del self.tokens[old]
        self.current_tokens[caller] = value
        self.tokens[value] = caller
        self.used_tokens.add(value)

    def deployment(self, ident, caller):
        record = self.deployments.get(ident)
        if record is None or (caller[0] == "team" and caller[1] != record["team_id"]):
            missing()
        return record

    def record_deployment(self, ident, day):
        timeline = self.deployment_history[ident]
        snapshot = (day, self.deployments[ident], self.inventory[ident])
        if timeline and timeline[-1][0] == day:
            timeline[-1] = snapshot
        else:
            timeline.append(snapshot)

    def deployment_at(self, ident, day):
        if day == self.day:
            return self.deployments[ident], self.inventory[ident]
        timeline = self.deployment_history[ident]
        index = bisect_right(timeline, day, key=lambda entry: entry[0]) - 1
        return timeline[index][1:]

    def update_exposure(self, deployment, advisory, running, day):
        ranges = self.advisory_ranges(advisory)
        if running is None or not includes(ranges, running[1]):
            if self.open[deployment].pop(advisory, None) is not None:
                periods = self.exposure_history[deployment][advisory]
                opened, fix_by, _ = periods[-1]
                periods[-1] = (opened, fix_by, day)
        elif advisory not in self.open[deployment]:
            severity = self.advisories[advisory]["severity"]
            fix_by = day + deadline(severity)
            self.open[deployment][advisory] = (day, fix_by)
            periods = self.exposure_history[deployment].setdefault(advisory, [])
            periods.append((day, fix_by, None))

    def advisory_ranges(self, advisory):
        return self.package_advisories[package_key(self.advisories[advisory])][advisory]

    def open_at(self, deployment, day):
        if day == self.day:
            return self.open.get(deployment, {})
        result = {}
        for advisory, periods in self.exposure_history.get(deployment, {}).items():
            index = bisect_right(periods, day, key=lambda period: period[0]) - 1
            if index >= 0:
                opened, fix_by, closed = periods[index]
                if closed is None or day < closed:
                    result[advisory] = (opened, fix_by)
        return result

    def top_level_paths(self, inventory):
        edges = {}
        roots = set(inventory)
        for package, (_, order) in inventory.items():
            edges[package] = tuple(target for target, _ in self.requirements.get((package, order), ())
                                   if target in inventory)
            roots.difference_update(edges[package])
        paths = defaultdict(list)
        for root in sorted(roots):
            visited = set()
            pending = [root]
            while pending:
                package = pending.pop()
                if package in visited:
                    continue
                visited.add(package)
                paths[package].append(root[1])
                pending.extend(edges[package])
        return paths

    def dependency_search(self, signature):
        key = tuple((package, order, self.release_revisions[package]) for package, order in signature)
        if key not in self.dependency_indexes:
            self.dependency_indexes[key] = BundleSearch(self, signature)
            if len(self.dependency_indexes) > 300:
                self.dependency_indexes.popitem(last=False)
        self.dependency_indexes.move_to_end(key)
        return self.dependency_indexes[key]

    def warm_dependency_search(self, ident, day=None):
        inventory = self.inventory[ident]
        if inventory and self.requirements:
            signature = tuple(sorted((package, order) for package, (_, order) in inventory.items()))
            search = self.dependency_search(signature)
            if search.solver is None:
                search.make_solver()
            prepare_deployment_plan(self, ident, self.day if day is None else day, search, weight)

    def apply(self, action, ident, body, saved_plan=None, caller=None, prepare=True):
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "The request day precedes the latest accepted day.")
        if action == "release":
            package, value = package_key(body), body["version"]
            ordering = version(package[0], value)
            if ordering in self.releases[package]:
                conflict("already_released", "The version was already released.")
            self.releases[package][ordering] = value
            requirements = body.get("requires", [])
            if requirements:
                self.requirements[package, ordering] = tuple(
                    ((package[0], item["package"]), parse_range(package[0], item["range"]))
                    for item in requirements
                )
            self.release_indexes.pop(package, None)
            self.release_revisions[package] += 1
            result = 201, {"release": {**body, "ecosystem": package[0], "requires": requirements}}
        elif action == "yank":
            package = package_key(body)
            ordering = version(package[0], body["version"])
            release = self.releases.get(package, {}).get(ordering)
            if release is None:
                conflict("unknown_release", "The yanked version has not been released.")
            if ordering in self.yanked[package]:
                conflict("already_yanked", "The release was already yanked.")
            self.yanked[package].add(ordering)
            self.release_indexes.pop(package, None)
            self.release_revisions[package] += 1
            result = 200, {"yank": {**body, "ecosystem": package[0], "version": release}}
        elif action == "freeze":
            deployment_id = body["deployment_id"]
            self.deployment(deployment_id, caller)
            self.freezes[deployment_id].append((body["from"], body["until"]))
            result = 201, {"freeze": body}
        elif action == "publish":
            advisory_id, package = body["advisory_id"], package_key(body)
            if advisory_id in self.advisories:
                conflict("already_exists", "The advisory already exists.")
            advisory = {key: value for key, value in body.items() if key != "day"}
            advisory.update(ecosystem=package[0], published_day=day, exploited_day=None)
            self.advisories[advisory_id] = advisory
            self.package_advisories[package][advisory_id] = [
                (bound(package[0], interval["introduced"]), bound(package[0], interval["fixed"]))
                for interval in body["ranges"]
            ]
            self.release_indexes.pop(package, None)
            for deployment in self.package_users[package]:
                self.update_exposure(deployment, advisory_id, self.inventory[deployment][package], day)
            result = 201, {"advisory": advisory}
        elif action == "exploited":
            advisory = self.advisories[ident]
            if advisory["exploited_day"] is not None:
                conflict("already_exploited", "The advisory was already flagged.")
            self.advisories[ident] = {**advisory, "exploited_day": day}
            result = 200, {"advisory": self.advisories[ident]}
        elif action == "scan":
            packages = body["packages"]
            new = {}
            for item in packages:
                package, value = package_key(item), item["version"]
                ordering = version(package[0], value)
                if ordering not in self.releases.get(package, ()):
                    conflict("unknown_release", "A scanned package version has not been released.")
                new[package] = value, ordering
            previous = self.inventory[ident]
            for package in previous.keys() - new.keys():
                self.package_users[package].remove(ident)
            for package in new.keys() - previous.keys():
                self.package_users[package].add(ident)
            for package in previous.keys() | new.keys():
                if new.get(package) != previous.get(package):
                    for advisory in self.package_advisories[package]:
                        self.update_exposure(ident, advisory, new.get(package), day)
            self.inventory[ident] = new
            records = [{"ecosystem": kind, "package": name, "version": new[kind, name][0]}
                       for kind, name in sorted(new)]
            self.deployments[ident] = {**self.deployments[ident], "last_scan_day": day,
                                       "packages": records}
            self.record_deployment(ident, day)
            if prepare:
                self.warm_dependency_search(ident, day)
            result = 200, {"deployment": self.deployments[ident]}
        elif action == "change":
            changes = {key: value for key, value in body.items() if key != "day"}
            self.deployments[ident] = {**self.deployments[ident], **changes}
            self.record_deployment(ident, day)
            result = 200, {"deployment": self.deployments[ident]}
        elif action == "token":
            if "team_id" in body:
                caller = ("team", body["team_id"])
                if caller not in self.current_tokens:
                    missing()
            else:
                caller = (body["role"], "")
            if body["token"] in self.used_tokens:
                conflict("token_taken", "The token has already been assigned.")
            self.set_token(caller, body["token"])
            result = 200, {"token": {key: value for key, value in body.items() if key != "token"}}
        elif action == "plan":
            if day in self.plans:
                conflict("already_planned", "A plan already exists for this day.")
            upgrades = self.plan(day, body["slots"]) if saved_plan is None else saved_plan
            self.plans.add(day)
            result = 201, {"plan": {**body, "upgrades": upgrades}}
        self.day = day
        self.summaries.pop(day, None)
        return result

    def summary(self, day):
        if day in self.summaries:
            return self.summaries[day]
        risk = overdue = exploited = count = 0
        for deployment_id in self.exposure_history:
            exposures = self.open_at(deployment_id, day)
            deployment, _ = self.deployment_at(deployment_id, day)
            count += len(exposures)
            for advisory_id, (_, fix_by) in exposures.items():
                advisory = self.advisories[advisory_id]
                overdue += day > fix_by
                exploited += exploited_by(advisory, day)
                risk += weight(deployment, advisory, fix_by, day)
        result = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": exploited, "risk": risk}
        if len(self.summaries) >= 256:
            self.summaries.clear()
        self.summaries[day] = result
        return result

    def exposures(self, caller, deployment_id, after, limit, selected_ecosystem, day):
        if deployment_id is not None:
            deployment_ids = [deployment_id]
        else:
            deployment_ids = sorted(self.exposure_history)
        results = []
        for ident in deployment_ids:
            if ident < after[0] or (caller[0] == "team" and self.deployments[ident]["team_id"] != caller[1]):
                continue
            open_exposures = self.open_at(ident, day)
            _, inventory = self.deployment_at(ident, day)
            paths = None
            for advisory_id in sorted(open_exposures):
                if (ident, advisory_id) <= after:
                    continue
                advisory = self.advisories[advisory_id]
                package = package_key(advisory)
                if selected_ecosystem is not None and package[0] != selected_ecosystem:
                    continue
                if len(results) == limit:
                    return {"exposures": results, "has_more": True}
                opened, fix_by = open_exposures[advisory_id]
                if paths is None:
                    paths = self.top_level_paths(inventory)
                results.append({"deployment_id": ident, "advisory_id": advisory_id,
                                "ecosystem": package[0], "package": package[1],
                                "version": inventory[package][0], "via": paths.get(package, []),
                                "opened_day": opened, "fix_by": fix_by,
                                "exploited": exploited_by(advisory, day),
                                "overdue": day > fix_by})
        return {"exposures": results, "has_more": False}

    def release_index(self, package):
        if package in self.release_indexes:
            return self.release_indexes[package]
        releases = sorted((order, text) for order, text in self.releases[package].items()
                          if order not in self.yanked[package])
        versions = [value for value, _ in releases]
        ids = tuple(sorted(self.package_advisories[package]))
        changes = [0] * (len(versions) + 1)
        affected_intervals = []
        for index, advisory_id in enumerate(ids):
            intervals = []
            for start, end in self.package_advisories[package][advisory_id]:
                first = 0 if start is None else bisect_left(versions, start)
                last = len(versions) if end is None else bisect_left(versions, end)
                if first < last:
                    intervals.append((first, last))
            merged = []
            for first, last in sorted(intervals):
                if merged and first <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
                else:
                    merged.append((first, last))
            for first, last in merged:
                changes[first] ^= 1 << index
                changes[last] ^= 1 << index
            affected_intervals.append(merged)
        masks = []
        mask = 0
        for delta in changes[:-1]:
            mask ^= delta
            masks.append(mask)
        advisory_indexes = {advisory_id: index for index, advisory_id in enumerate(ids)}
        result = (versions, releases, advisory_indexes, masks, affected_intervals)
        self.release_indexes[package] = result
        return result

    def plan(self, day, slots):
        if slots == 0:
            return []
        if self.requirements:
            return plan_with_requirements(self, day, slots, weight)
        candidates = []
        groups = defaultdict(list)
        choices = {}
        risk_tables = {}
        for deployment_id, open_exposures in self.open.items():
            deployment = self.deployments[deployment_id]
            if (not open_exposures or day % 7 not in deployment["windows"]
                    or any(first <= day <= last for first, last in self.freezes.get(deployment_id, ()))):
                continue
            packages = defaultdict(dict)
            for advisory_id, (_, fix_by) in open_exposures.items():
                packages[package_key(self.advisories[advisory_id])][advisory_id] = day > fix_by
            for package, open_package in packages.items():
                running = self.inventory[deployment_id][package][1]
                signature = (package, running, tuple(sorted(open_package.items())))
                if signature not in choices:
                    if package not in risk_tables:
                        risk_tables[package] = self.release_risk(package)
                    choices[signature] = self.best_upgrade(package, running, open_package,
                                                           risk_tables[package])
                choice = choices[signature]
                if choice is not None:
                    reduction, closed_risk, target = choice
                    criticality = deployment["criticality"]
                    upgrade = {"deployment_id": deployment_id, "ecosystem": package[0],
                               "package": package[1], "version": target}
                    benefit = reduction * criticality, closed_risk * criticality
                    if package[0] == "plain":
                        candidates.append((-benefit[0], -benefit[1], package, target,
                                           deployment_id, [upgrade]))
                    else:
                        groups[package, target].append((deployment_id, benefit, upgrade))
        for (package, target), members in groups.items():
            ordered = sorted(members)
            reduction = sum(benefit[0] for _, benefit, _ in ordered)
            closed = sum(benefit[1] for _, benefit, _ in ordered)
            candidates.append((-reduction, -closed, package, target, ordered[0][0],
                               [upgrade for _, _, upgrade in ordered]))
        candidates.sort()
        return [upgrade for *_, upgrades in candidates[:slots] for upgrade in upgrades]

    def release_risk(self, package):
        versions, _, indexes, _, intervals = self.release_index(package)
        changes = [0] * (len(versions) + 1)
        weights = {}
        for advisory_id, index in indexes.items():
            advisory = self.advisories[advisory_id]
            base = advisory["severity"] * (10 if advisory["exploited_day"] is not None else 1)
            weights[advisory_id] = base
            for first, last in intervals[index]:
                changes[first] += base
                changes[last] -= base
        risk = 0
        risks = []
        for delta in changes[:-1]:
            risk += delta
            risks.append(risk)
        ranked = sorted(range(len(versions)), key=risks.__getitem__)
        return risks, weights, ranked

    def best_upgrade(self, package, running, open_package, risk_table):
        versions, releases, indexes, masks, _ = self.release_index(package)
        base_risks, weights, ranked = risk_table
        start = bisect_right(versions, running)
        if start == len(versions):
            return None
        open_mask = 0
        open_risk = 0
        open_weights = []
        for advisory_id, overdue in open_package.items():
            bit = 1 << indexes[advisory_id]
            base = weights[advisory_id]
            extra = 4 * base if overdue else 0
            open_mask |= bit
            open_risk += base + extra
            open_weights.append((bit, base + extra, extra))
        best = None
        explored = 0
        # Base risk is a lower bound. Sweep the version intervals if too many
        # candidates need their deployment-specific overdue adjustment.
        for index in ranked:
            if best is not None and base_risks[index] > open_risk - best[0]:
                break
            mask = masks[index]
            if index < start or not (open_mask & ~mask):
                continue
            explored += 1
            if explored > 16:
                return self.sweep_upgrades(package, start, open_package, risk_table,
                                           open_mask, open_risk)
            closed = overdue_risk = 0
            for bit, exposure_weight, extra in open_weights:
                if mask & bit:
                    overdue_risk += extra
                else:
                    closed += exposure_weight
            score = (open_risk - base_risks[index] - overdue_risk, closed, -index)
            if best is None or score > best:
                best = score
        if best is None:
            return None
        reduction, closed, neg_index = best
        return reduction, closed, releases[-neg_index][1]

    def sweep_upgrades(self, package, start, open_package, risk_table, open_mask, open_risk):
        versions, releases, indexes, masks, intervals = self.release_index(package)
        base_risks, weights, _ = risk_table
        overdue_changes = [0] * (len(versions) + 1)
        retained_changes = [0] * (len(versions) + 1)
        for advisory_id, overdue in open_package.items():
            index = indexes[advisory_id]
            base = weights[advisory_id]
            extra = 4 * base if overdue else 0
            exposure_weight = base + extra
            for first, last in intervals[index]:
                if last <= start:
                    continue
                first = max(first, start)
                overdue_changes[first] += extra
                overdue_changes[last] -= extra
                retained_changes[first] += exposure_weight
                retained_changes[last] -= exposure_weight
        overdue_risk = retained = 0
        best = None
        for index in range(start, len(versions)):
            overdue_risk += overdue_changes[index]
            retained += retained_changes[index]
            if not (open_mask & ~masks[index]):
                continue
            score = (open_risk - base_risks[index] - overdue_risk, open_risk - retained)
            if best is None or score > best[:2]:
                best = (*score, releases[index][1])
        return best
