
from .hashing import blake3_compress

NULL = int(0)


def build_tree(leaves, depth):
    n = 1 << depth
    assert len(leaves) == n, f"the leaf count must be 2^{depth} = {n}, got {len(leaves)}"
    levels = [[int(x) for x in leaves]]
    for _ in range(depth):
        prev = levels[-1]
        cur = []
        for i in range(0, len(prev), 2):
            cur.append(blake3_compress(prev[i], prev[i + 1]))
        levels.append(cur)
    return levels


def compute_path(idx, tree):
    depth = len(tree) - 1
    siblings, bits = [], []
    leaf_idx = int(idx)
    for d in range(depth):
        siblings.append(tree[d][leaf_idx ^ 1])
        bits.append(leaf_idx & 1)
        leaf_idx >>= 1
    return siblings, bits


_ZERO_SUBTREE = {0: NULL}


def zero_subtree_root(level):
    if level in _ZERO_SUBTREE:
        return _ZERO_SUBTREE[level]
    cur = zero_subtree_root(level - 1)
    r = blake3_compress(cur, cur)
    _ZERO_SUBTREE[level] = r
    return r


def _occupied_nodes(lv, depth):
    occ = set()
    for L in lv:
        for level in range(depth + 1):
            occ.add((level, L >> level))
    return occ


def _sparse_build(level, idx, leaves, nodes, occ=None):
    key = (level, idx)
    hit = nodes.get(key)
    if hit is not None:
        return hit
    if level == 0:
        r = int(leaves.get(idx, NULL))
    elif occ is not None and key not in occ:
        r = zero_subtree_root(level)
    else:
        left = _sparse_build(level - 1, idx << 1, leaves, nodes, occ)
        right = _sparse_build(level - 1, (idx << 1) | 1, leaves, nodes, occ)
        z = zero_subtree_root(level - 1)
        if left == z and right == z:
            r = zero_subtree_root(level)
        else:
            r = blake3_compress(left, right)
    nodes[key] = r
    return r


def build_tree_sparse(leaves, depth):
    if isinstance(leaves, (list, tuple)):
        lv = {}
        for i, x in enumerate(leaves):
            if int(x) != NULL:
                lv[i] = int(x)
    else:
        lv = {}
        for i, v in leaves.items():
            if int(v) != NULL:
                lv[int(i)] = int(v)
    nodes = {}
    occ = _occupied_nodes(lv, depth)
    root = _sparse_build(depth, 0, lv, nodes, occ)
    return {'depth': depth, 'leaves': lv, 'nodes': nodes,
            'occ': occ, 'root': root}


def compute_path_sparse(idx, tree):
    depth = tree['depth']
    lv, nodes = tree['leaves'], tree['nodes']
    occ = tree.get('occ') or _occupied_nodes(lv, depth)
    idx = int(idx)
    siblings, bits = [], []
    for d in range(depth):
        sib_i = (idx >> d) ^ 1
        siblings.append(_sparse_build(d, sib_i, lv, nodes, occ))
        bits.append((idx >> d) & 1)
    return siblings, bits


def root_from_path(leaf, siblings, bits):
    cur = int(leaf)
    for sib, bit in zip(siblings, bits):
        if bit == 0:
            cur = blake3_compress(cur, sib)
        else:
            cur = blake3_compress(sib, cur)
    return cur
