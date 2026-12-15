import json
import os
import sys

import psycopg2

DEV_RUN = os.path.join(os.environ.get("VULNOPS_TEST_ROOT", ""), "run")
ALLOWED = {"vulnops_test", "vulnops_migtest"}
EXCLUDED_TABLES = {"alembic_version"}


def snapshot(dbname: str) -> dict:
    if dbname not in ALLOWED:
        raise SystemExit(f"refusing database {dbname!r}; allowed: {sorted(ALLOWED)}")
    conn = psycopg2.connect(dbname=dbname, host=DEV_RUN, user="vulnops_test")
    cur = conn.cursor()
    snap = {"tables": {}, "enums": {}, "sequences": []}

    cur.execute("""
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1""")
    for (t,) in cur.fetchall():
        if t in EXCLUDED_TABLES:
            continue
        snap["tables"][t] = {"columns": {}, "indexes": {}, "constraints": {}}

    cur.execute("""
        SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
               pg_get_expr(d.adbin, d.adrelid)
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY 1, a.attnum""")
    for t, col, typ, notnull, default in cur.fetchall():
        if t in snap["tables"]:
            snap["tables"][t]["columns"][col] = {"type": typ, "not_null": notnull, "default": default}

    cur.execute("""
        SELECT t.relname, i.relname, pg_get_indexdef(ix.indexrelid),
               EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = ix.indexrelid)
        FROM pg_index ix
        JOIN pg_class i ON i.oid = ix.indexrelid
        JOIN pg_class t ON t.oid = ix.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public' ORDER BY 1, 2""")
    for t, name, defn, backs_constraint in cur.fetchall():
        if t in snap["tables"]:
            snap["tables"][t]["indexes"][name] = {
                "def": defn.replace(f" INDEX {name} ON ", " INDEX <name> ON "),
                "constraint_index": backs_constraint,
            }

    cur.execute("""
        SELECT c.relname, k.conname, k.contype, pg_get_constraintdef(k.oid)
        FROM pg_constraint k
        JOIN pg_class c ON c.oid = k.conrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' ORDER BY 1, 2""")
    for t, name, ctype, defn in cur.fetchall():
        if t in snap["tables"]:
            snap["tables"][t]["constraints"][name] = {"type": ctype, "def": defn}

    cur.execute("""
        SELECT t.typname, e.enumlabel FROM pg_type t
        JOIN pg_enum e ON e.enumtypid = t.oid
        JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public' ORDER BY 1, e.enumsortorder""")
    for typ, label in cur.fetchall():
        snap["enums"].setdefault(typ, []).append(label)

    cur.execute("""
        SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'S' ORDER BY 1""")
    snap["sequences"] = [r[0] for r in cur.fetchall()]
    conn.close()
    return snap


def _keyed(items: dict, ignore_names: bool, kind: str) -> dict:
    """Optionally re-key indexes/constraints by definition instead of name."""
    if not ignore_names:
        return items
    out = {}
    for name, v in items.items():
        out[f"{kind}:{json.dumps(v, sort_keys=True)}"] = v
    return out


def diff(a: dict, b: dict, ignore_names: bool = False) -> list[str]:
    out = []
    ta, tb = set(a["tables"]), set(b["tables"])
    for t in sorted(ta - tb):
        out.append(f"TABLE only in A: {t}")
    for t in sorted(tb - ta):
        out.append(f"TABLE only in B: {t}")
    for t in sorted(ta & tb):
        A, B = a["tables"][t], b["tables"][t]
        for c in sorted(set(A["columns"]) | set(B["columns"])):
            ca, cb = A["columns"].get(c), B["columns"].get(c)
            if ca is None:
                out.append(f"COLUMN only in B: {t}.{c} {cb}")
            elif cb is None:
                out.append(f"COLUMN only in A: {t}.{c} {ca}")
            else:
                for k in ("type", "not_null", "default"):
                    if ca[k] != cb[k]:
                        out.append(f"COLUMN {k} differs: {t}.{c}: A={ca[k]!r} B={cb[k]!r}")
        for kind in ("indexes", "constraints"):
            ka = _keyed(A[kind], ignore_names, kind)
            kb = _keyed(B[kind], ignore_names, kind)
            for n in sorted(set(ka) | set(kb)):
                va, vb = ka.get(n), kb.get(n)
                if va != vb:
                    out.append(f"{kind[:-1].upper()} {t}.{n}: A={va} B={vb}")
    for e in sorted(set(a["enums"]) | set(b["enums"])):
        if a["enums"].get(e) != b["enums"].get(e):
            out.append(f"ENUM {e}: A={a['enums'].get(e)} B={b['enums'].get(e)}")
    if sorted(a["sequences"]) != sorted(b["sequences"]):
        out.append(f"SEQUENCES: A={a['sequences']} B={b['sequences']}")
    return out


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "snapshot":
        json.dump(snapshot(sys.argv[2]), sys.stdout, indent=1, sort_keys=True)
    elif len(sys.argv) >= 4 and sys.argv[1] == "diff":
        lines = diff(json.load(open(sys.argv[2])), json.load(open(sys.argv[3])),
                     ignore_names="--ignore-names" in sys.argv)
        print("\n".join(lines) if lines else "NO DIFFERENCES")
        sys.exit(1 if lines else 0)
    else:
        print(__doc__)
        sys.exit(2)
