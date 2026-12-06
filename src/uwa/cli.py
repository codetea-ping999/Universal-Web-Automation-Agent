"""Local CLI for fixture-only execution."""
import argparse
import json
import sys
from .domain import ActionKind, Mode, State, TaskSpec
from .runner import run
from .storage import Store


def expected_effect(proposal):
    if proposal.kind == ActionKind.SUBMIT:
        return "Record one synthetic submission"
    return "Read rows from the synthetic table"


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
    delete = sub.add_parser("delete", help="Delete a terminal run and its audit records")
    delete.add_argument("run_id")
    recover = sub.add_parser("recover", help="Stop one abandoned run; no other runner may be active")
    recover.add_argument("run_id")
    args = parser.parse_args()
    store = Store(args.db)
    preview_data = {}
    extracted_data = {}
    try:
        if args.command == "run":
            spec = TaskSpec(args.scenario, Mode.APPROVED_WRITE if args.allow_write else Mode.READ_ONLY)
            def confirm(proposal):
                print(
                    f"Fixture only: {proposal.kind.value} {proposal.origin} "
                    f"{proposal.target} {proposal.value}",
                    file=sys.stderr,
                )
                print(f"Expected effect: {expected_effect(proposal)}", file=sys.stderr)
                print("Type APPROVE to submit: ", end="", file=sys.stderr, flush=True)
                return sys.stdin.readline().rstrip("\r\n") == "APPROVE"

            def preview(proposal, decision):
                preview_data.update(
                    action_id=proposal.action_id,
                    action=proposal.kind.value,
                    origin=proposal.origin,
                    target=proposal.target,
                    value=proposal.value,
                    policy=decision.value,
                    expected_effect=expected_effect(proposal),
                )

            def collect_result(proposal, value):
                if proposal.kind == ActionKind.EXTRACT:
                    extracted_data["rows"] = value

            run_id = run(store, spec, dry_run=args.dry_run, confirm=confirm, preview=preview,
                         result_sink=collect_result)
        else:
            run_id = args.run_id
        if args.command == "recover":
            try:
                state = store.recover_run(run_id)
            except KeyError:
                parser.error("unknown run ID")
            print(json.dumps({"run_id": run_id, "state": state.value}))
            return 0
        if args.command == "delete":
            try:
                store.delete_run(run_id)
            except KeyError:
                parser.error("unknown run ID")
            except ValueError as exc:
                parser.error(str(exc))
            print(json.dumps({"run_id": run_id, "deleted": True}))
            return 0
        try:
            state = store.state(run_id)
        except KeyError:
            parser.error("unknown run ID")
        result = {"run_id": run_id, "state": state.value, "events": store.events(run_id)}
        if args.command == "show":
            result["event_records"] = store.event_records(run_id)
            result["proposals"] = store.proposals(run_id)
            result["actions"] = store.actions(run_id)
            result["decisions"] = store.decisions(run_id)
            result["verifications"] = store.verifications(run_id)
        if state == State.PREVIEWED and preview_data:
            result["preview"] = preview_data
        if state == State.SUCCEEDED and extracted_data:
            result["result"] = extracted_data
        print(json.dumps(result))
        return 0 if state in {State.SUCCEEDED, State.PREVIEWED} else 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
