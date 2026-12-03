"""Local CLI for fixture-only execution."""
import argparse
import json
from .domain import Mode, State, TaskSpec
from .runner import run
from .storage import Store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=":memory:")
    sub = parser.add_subparsers(dest="command", required=True)
    execute = sub.add_parser("run")
    execute.add_argument("--scenario", required=True, choices=["read-table", "approved-form"])
    execute.add_argument("--dry-run", action="store_true")
    execute.add_argument("--allow-write", action="store_true",
                         help="Allow prompting for one synthetic submission")
    show = sub.add_parser("show")
    show.add_argument("run_id")
    args = parser.parse_args()
    store = Store(args.db)
    try:
        if args.command == "run":
            spec = TaskSpec(args.scenario, Mode.APPROVED_WRITE if args.allow_write else Mode.READ_ONLY)
            def confirm(proposal):
                print(f"Fixture only: {proposal.kind.value} {proposal.origin} {proposal.target} {proposal.value}")
                try:
                    return input("Type APPROVE to submit: ") == "APPROVE"
                except EOFError:
                    return False
            run_id = run(store, spec, dry_run=args.dry_run, confirm=confirm)
        else:
            run_id = args.run_id
        try:
            state = store.state(run_id)
        except KeyError:
            parser.error("unknown run ID")
        print(json.dumps({"run_id": run_id, "state": state.value, "events": store.events(run_id)}))
        return 0 if state == State.SUCCEEDED else 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
