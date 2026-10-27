from collections import defaultdict, deque


def own_children(graph: dict) -> dict:
    children = defaultdict(list)
    for e in graph['depends_on']:
        for app in e['resolved_in']:
            children[(app, e['source'])].append(e['target'])
    return children


def bfs_paths(start: str, children_of) -> dict[str, list[str]]:
    paths, queue = {start: [start]}, deque([start])
    while queue:
        node = queue.popleft()
        for child in sorted(children_of(node)):
            if child not in paths:
                paths[child] = paths[node] + [child]
                queue.append(child)
    return paths