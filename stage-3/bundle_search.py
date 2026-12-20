from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from pysat.card import CardEnc, EncType
from pysat.solvers import Solver

UNRESOLVED = object()
PREPARATION_CONFLICT_LIMIT = 10_000


def bits(mask):
    while mask:
        bit = mask & -mask
        yield bit
        mask ^= bit


def interval(orders, bounds):
    lower, upper = bounds
    start = 0 if lower is None else bisect_left(orders, lower)
    stop = len(orders) if upper is None else bisect_left(orders, upper)
    return (1 << stop) - (1 << start)


def query_signature(closing, prior):
    return (tuple(sorted(prior.items())),
            tuple(sorted((key, tuple(values)) for key, values in closing.items())))


class BundleSearch:
    """A dependency constraint problem for one installed package set."""

    def __init__(self, fleet, signature):
        self.packages = {package: index for index, (package, _) in enumerate(signature)}
        self.names = tuple(self.packages)
        self.orders = []
        self.positions = []
        for package, installed in signature:
            versions, *_ = fleet.release_index(package)
            available = (installed, *versions[bisect_right(versions, installed):])
            self.positions.append({order: 1 << index for index, order in enumerate(available)})
            self.orders.append(available)
        self.domains = [(1 << len(orders)) - 1 for orders in self.orders]
        edges = defaultdict(dict)
        for owner, (package, orders) in enumerate(zip(self.names, self.orders)):
            for option, order in enumerate(orders):
                bit = 1 << option
                requirements = fleet.requirements.get((package, order), ())
                if option and any(target not in self.packages for target, _ in requirements):
                    self.domains[owner] &= ~bit
                    continue
                for target_package, bounds in requirements:
                    target = self.packages.get(target_package)
                    if target is None:
                        continue
                    allowed = interval(self.orders[target], bounds) | int(option == 0)
                    if allowed != self.domains[target]:
                        edges[owner, target][bit] = allowed
        self.edges = [[] for _ in self.orders]
        for (owner, target), relation in edges.items():
            restricted = sum(relation)
            edge = (owner, target, restricted, relation)
            self.edges[owner].append(edge)
            self.edges[target].append(edge)
        self.propagate(self.domains, range(len(self.orders)))
        self.solver = None
        self.budget_selectors = {}
        self.prepared = {}

    def propagate(self, domains, changes):
        pending = deque(changes)
        queued = set(pending)
        while pending:
            index = pending.popleft()
            queued.remove(index)
            for owner, target, restricted, relation in self.edges[index]:
                source, destination = domains[owner], domains[target]
                if index == target:
                    supported = source & ~restricted
                    for bit in bits(source & restricted):
                        if relation[bit] & destination:
                            supported |= bit
                    other = owner
                else:
                    if source & ~restricted:
                        continue
                    supported = 0
                    for bit in bits(source):
                        supported |= relation[bit]
                    supported &= destination
                    other = target
                if supported == 0:
                    return False
                if supported != domains[other]:
                    domains[other] = supported
                    if other not in queued:
                        queued.add(other)
                        pending.append(other)
        return True

    def make_solver(self):
        # Threshold literals encode version intervals as bounds in the solver.
        self.literals = []
        thresholds = []
        next_var = 0
        for available in self.orders:
            size = len(available)
            self.literals.append(tuple(range(next_var + 1, next_var + size + 1)))
            next_var += size
            thresholds.append((None, *range(next_var + 1, next_var + size)))
            next_var += size - 1
        clauses = []
        for index, literals in enumerate(self.literals):
            limits = thresholds[index]
            for option, literal in enumerate(literals):
                if not self.domains[index] & (1 << option):
                    clauses.append([-literal])
                definition = [literal]
                if option:
                    clauses.append([-literal, limits[option]])
                    definition.append(-limits[option])
                if option + 1 < len(literals):
                    clauses.append([-literal, -limits[option + 1]])
                    definition.append(limits[option + 1])
                    if option:
                        clauses.append([-limits[option + 1], limits[option]])
                clauses.append(definition)
            for owner, target, _, relation in self.edges[index]:
                if owner != index:
                    continue
                for option, allowed in relation.items():
                    if not self.domains[owner] & option:
                        continue
                    literal = literals[option.bit_length() - 1]
                    target_limits = thresholds[target]
                    if not allowed:
                        clauses.append([-literal])
                        continue
                    start = (allowed & -allowed).bit_length() - 1
                    stop = allowed.bit_length()
                    if stop < len(target_limits):
                        clauses.append([-literal, -target_limits[stop]])
                    if start:
                        clauses.append([-literal, target_limits[start]])
                    elif allowed & 1 and allowed > 1 and not allowed & 2:
                        later = allowed & ~1
                        start = (later & -later).bit_length() - 1
                        clauses.append([-literal, -target_limits[1], target_limits[start]])
        self.next_var = next_var
        self.solver = Solver(name="minisat22", bootstrap_with=clauses)
        self.solver.set_phases([literals[0] for literals in self.literals])

    def budget_clause(self, free, budget):
        key = (tuple(free), budget)
        if key in self.budget_selectors:
            return self.budget_selectors[key]
        if all(available.bit_count() == 1 for available in free):
            # A prior assignment uses its already reserved slot and is an assumption.
            cost = [-literals[0] for literals in self.literals]
            budget += sum(available != 1 for available in free)
            implications = []
        else:
            cost = []
            implications = []
            for index, available in enumerate(free):
                paid = self.domains[index] & ~available
                if not paid:
                    continue
                self.next_var += 1
                cost.append(self.next_var)
                for bit in bits(paid):
                    implications.append([-self.literals[index][bit.bit_length() - 1], self.next_var])
        if budget >= len(cost):
            return None
        self.next_var += 1
        selector = self.next_var
        cardinality = CardEnc.atmost(lits=cost, bound=budget, top_id=selector,
                                      encoding=EncType.seqcounter)
        self.next_var = max(selector, cardinality.nv)
        self.solver.append_formula([[-selector, *clause] for clause in implications + cardinality.clauses])
        self.budget_selectors[key] = selector
        return selector

    def solve(self, domains, free, budget, closures, effort):
        if self.solver is None:
            self.make_solver()
        assumptions = []
        for index, domain in enumerate(domains):
            if domain.bit_count() == 1:
                assumptions.append(self.literals[index][domain.bit_length() - 1])
            else:
                excluded = self.domains[index] & ~domain
                assumptions.extend(-self.literals[index][bit.bit_length() - 1] for bit in bits(excluded))
        if budget < sum(bool(domain & ~available) for domain, available in zip(domains, free)):
            selector = self.budget_clause(free, budget)
            if selector is not None:
                assumptions.append(selector)
        if len(closures) > 1:
            self.next_var += 1
            selector = self.next_var
            targets = [self.literals[index][bit.bit_length() - 1]
                       for index, allowed in closures.items() for bit in bits(allowed)]
            self.solver.add_clause([-selector, *targets])
            assumptions.append(selector)
            self.solver.set_phases([
                self.literals[index][(allowed & -allowed).bit_length() - 1]
                for index, allowed in closures.items()
            ])
        if effort is not None:
            self.solver.conf_budget(effort)
            satisfiable = self.solver.solve_limited(assumptions=assumptions, expect_interrupt=True)
        else:
            self.solver.conf_budget(-1)
            satisfiable = self.solver.solve(assumptions=assumptions)
        if satisfiable is None:
            return UNRESOLVED
        if not satisfiable:
            return None
        model = self.solver.get_model()
        return [next(1 << option for option, literal in enumerate(literals) if model[literal - 1] > 0)
                for literals in self.literals]

    def find(self, closing, prior, bought, budget, effort=None, prepared_only=False):
        signature = query_signature(closing, prior)
        prepared = self.prepared.get(signature, UNRESOLVED)
        if prepared is None:
            return None
        if prepared is not UNRESOLVED:
            cost = sum(order not in bought.get(name, ()) for name, order in prepared.items())
            if cost <= budget:
                return prepared
        if prepared_only:
            return UNRESOLVED
        domains = self.domains.copy()
        free = [1] * len(domains)
        changes = []
        for name, purchased in bought.items():
            if name in self.packages:
                index = self.packages[name]
                free[index] |= sum(self.positions[index].get(order, 0) for order in purchased)
        for name, (order, _) in prior.items():
            index = self.packages[name]
            fixed = self.positions[index][order]
            domains[index] &= fixed
            free[index] = fixed
            changes.append(index)
        closures = {}
        for package, orders in closing.items():
            index = self.packages[package]
            allowed = sum(self.positions[index][order] for order in orders) & domains[index]
            if allowed:
                closures[index] = allowed
        if not closures:
            return None
        # Early pruning helps small budgets, while the native solver propagates
        # the same constraints for larger candidates.
        if not all(domains) or (budget < 8 and not self.propagate(domains, changes)):
            return None

        remaining = budget - sum(not domain & available for domain, available in zip(domains, free))
        if remaining < 0:
            return None
        if remaining == 0:
            changed = []
            for index, domain in enumerate(domains):
                available = domain & free[index]
                if available and available != domain:
                    domains[index] = available
                    changed.append(index)
            if changed and not self.propagate(domains, changed):
                return None
        closures = {index: allowed & domains[index] for index, allowed in closures.items()
                    if allowed & domains[index]}
        if not closures:
            return None
        if len(closures) == 1:
            root, allowed = next(iter(closures.items()))
            domains[root] &= allowed
            if not self.propagate(domains, [root]):
                return None
        preferred = []
        for domain, available in zip(domains, free):
            candidates = domain & available or domain
            preferred.append(candidates & -candidates)
        simple = all(not restricted & preferred[owner] or relation[preferred[owner]] & preferred[target]
                     for index, edges in enumerate(self.edges)
                     for owner, target, restricted, relation in edges if owner == index)
        sufficient = any(preferred[index] & allowed for index, allowed in closures.items())
        affordable = sum(not choice & available for choice, available in zip(preferred, free)) <= budget
        result = preferred if simple and sufficient and affordable else self.solve(domains, free, budget, closures, effort)
        if result is None or result is UNRESOLVED:
            return result
        return {name: self.orders[index][chosen.bit_length() - 1]
                for index, (name, chosen) in enumerate(zip(self.names, result))
                if chosen != 1 and name not in prior}

    def prepare(self, closing, prior):
        # An inconclusive scan-time probe leaves the ordinary search available.
        signature = query_signature(closing, prior)
        if signature not in self.prepared:
            # Resolve harder negative cases ahead of planning. If the bound is
            # reached, the exact request-time search still applies.
            result = self.find(closing, prior, {}, len(self.names) - len(prior),
                               effort=PREPARATION_CONFLICT_LIMIT)
            if result is not UNRESOLVED:
                if len(self.prepared) == 8:
                    self.prepared.pop(next(iter(self.prepared)))
                self.prepared[signature] = result
