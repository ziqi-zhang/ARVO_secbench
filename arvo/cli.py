import argparse
import json
import sys
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from .reproducer import verify
from .myreproducer import my_verify_all_issues, my_verify_all_issues_multithread, my_verify
from .utils import *
from .Locator import report
from .utils_log import *
from .utils_meta import my_getMeta

def cli_reproduce(localId):
    res = verify(localId, False)
    if res:
        out = OSS_IMG / f"{localId}"
        print(f"[+] Successfully reproduced {localId=}, see: {out}")
        return out
    else:
        print("[-] Failed to Reproduce")
        return False

def cli_reproduce_push(localId):
    res = verify(localId, True)
    if res:
        out = OSS_IMG / f"{localId}"
        print(f"[+] Successfully reproduced {localId=}, see: {out}")
        return out
    else:
        print("[-] Failed to Reproduce")
        return False

def cli_my_reproduce(localId):
    res = my_verify(localId, False)
    if res:
        out = OSS_IMG / f"{localId}"
        print(f"[+] Successfully reproduced {localId=}, see: {out}")
        return out
    else:
        print("[-] Failed to Reproduce")
        return False

from .utils_init import ARVO, DOCKER_PUSH_QUEUE


def cli_reproduce_project(pname, threads=1):
    db_path = ARVO.parent / "arvo.db"
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute("SELECT localId FROM arvo WHERE project = ?", (pname,))
        local_ids = [row[0] for row in cursor.fetchall()]
    if local_ids:
        INFO(f"Loaded {len(local_ids)} localIds for {pname} from {db_path}")    

    local_ids = [local_id for local_id in local_ids if int(local_id) <= 42510000]
    if not local_ids:
        WARN(f"No bugs for project {pname} with localId <= 42510000")
        return False

    INFO(f"Found {len(local_ids)} bugs for project {pname} before 42510000")
    overall_success = True
    skipped = 0
    threads = max(1, int(threads))

    pending_ids = []
    for local_id in local_ids:
        queue_hits = [suffix for suffix in ("vul", "fix") if (DOCKER_PUSH_QUEUE / f"{local_id}-{suffix}.tar").exists()]
        if queue_hits:
            INFO(f"Skipping localId={local_id}; queued images already exist for {', '.join(queue_hits)}")
            skipped += 1
            continue
        pending_ids.append(local_id)

    if not pending_ids:
        INFO(f"All {len(local_ids)} localIds already queued in docker-push-queue; nothing to reproduce.")
        if skipped:
            INFO(f"Skipped {skipped} localIds already queued in docker-push-queue")
        return True

    def _verify_worker(local_id):
        INFO(f"Verifying localId={local_id}")
        try:
            result = verify(local_id, True)
        except Exception as exc:
            WARN(f"Exception while verifying localId={local_id}: {exc}")
            return False

        if result:
            SUCCESS(f"Successfully reproduced localId={local_id}")
            return True
        else:
            WARN(f"Failed to reproduce localId={local_id}")
            return False

    if threads == 1 or len(pending_ids) == 1:
        for local_id in pending_ids:
            if not _verify_worker(local_id):
                overall_success = False
    else:
        INFO(f"Running verification with {threads} threads")
        with ThreadPoolExecutor(max_workers=threads) as executor:
            future_map = {executor.submit(_verify_worker, lid): lid for lid in pending_ids}
            for future in as_completed(future_map):
                if not future.result():
                    overall_success = False

    if overall_success:
        SUCCESS(f"All bugs reproduced successfully for project {pname}")
    else:
        WARN(f"Some bugs failed to reproduce for project {pname}")

    if skipped:
        INFO(f"Skipped {skipped} localIds already queued in docker-push-queue")

    return overall_success

def cli_srcmap():
    # Download all the srcmaps for the oss-fuzz issues
    res = my_getMeta()
    print(res)

def cli_my_reproduce_all():
    res = my_verify_all_issues(False)

def cli_my_reproduce_all_multithread(num_threads=10):
    res = my_verify_all_issues_multithread(False, num_threads)


def cli_report(localId):
    res = report(localId,False)
    print(res)
def cli_list(pname):
    res = listProject(pname)
    if not res:
        WARN(f"Not found, check the provided project name {pname=}")
    else:
        print(res)
def cli_check_localId(localId,verbose=False):
    reproduciable = True if localId in getDone() else False
    patch_located = True if localId in getReports() else False
    pname = getPname(localId)
    INFO(f"{pname=} {localId=}")
    if reproduciable:
        SUCCESS("Reproduced: \tTrue")
    else:
        WARN("Reproduced: \tFalse")
    if patch_located:
        SUCCESS("Patch Located: \tTrue")
    else:
        WARN("Patch Located: \tFalse")
    if verbose and (not reproduciable or not patch_located):
        INFO("Reasons:")
        possible_image_err   = ARVO / "CrashLog" / f"{localId}_Image.log"
        possible_compile_err = ARVO / "CrashLog" / f"{localId}_Compile.log"
        log_file = ARVO / "Log" / "_Event.log"
        crash_file = ARVO / "_CrashLOGs"
        if possible_image_err.exists():
            os.system(f"tail -n 100 {possible_image_err}")
        if possible_compile_err.exists():
            os.system(f"tail -n 100 {possible_compile_err}")
        INFO("[Event Log]")
        os.system(f"grep -r {localId} {log_file}")
        INFO("[Crash Log]")
        os.system(f"grep -r {localId} {crash_file}")
        
def cli_check(localId_project):
    if localId_project.isdigit():
        localId = int(localId_project)
        cli_check_localId(localId,True)
    else:
        pname = localId_project
        for x in listProject(pname):
            cli_check_localId(x)
    
def cli_show(localId):
    res = getReport(localId)
    if not res:
        WARN(f"No Report Found for {localId=}")
    else:
        print(json.dumps(res,indent=4))
def cli_summary():
    pass
def main():
    parser = argparse.ArgumentParser(prog="arvo", description="ARVO CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # reproduce
    p_reproduce = subparsers.add_parser("reproduce", help="Reproduce a bug")
    p_reproduce_push = subparsers.add_parser("reproduce_push", help="Reproduce a bug and push the image to the remote repository")
    p_reproduce.add_argument("localId", type=int)
    p_reproduce_push.add_argument("localId", type=int)

    # reproduce project
    p_reproduce_project = subparsers.add_parser("reproduce_project", help="Reproduce all the bugs in a project")
    p_reproduce_project.add_argument("pname", type=str)
    p_reproduce_project.add_argument("--threads", type=int, default=1, help="Number of threads to use for verification (default: 1)")

    # report
    p_report = subparsers.add_parser("report", help="Generate a report")
    p_report.add_argument("localId", type=int)

    # list
    p_list = subparsers.add_parser("list", help="List the localIds belong to a specific project in meta")
    p_list.add_argument("pname", type=str)

    # check status
    p_check = subparsers.add_parser("check", help="Check the reproducing status")
    p_check.add_argument("localId_project", type=str)

    # show report
    p_show = subparsers.add_parser("show", help="Print the report")
    p_show.add_argument("localId", type=int)

    # summary
    p_summary = subparsers.add_parser("summary", help="Print the summary of current reproducing process")

    # debug
    p_debug = subparsers.add_parser("debug", help="Debug the reproducing process")
    p_metadata = subparsers.add_parser("srcmap", help="Get the srcmap")
    p_reproduce_all = subparsers.add_parser("reproduce_all", help="Reproduce all the issues")
    p_reproduce_all_multithread = subparsers.add_parser("reproduce_all_multithread", help="Reproduce all the issues using multiple threads")
    p_reproduce_all_multithread.add_argument("--threads", type=int, default=20, help="Number of threads to use (default: 10)")

    args = parser.parse_args()

    if args.command == "reproduce":
        cli_reproduce(args.localId)
    elif args.command == "reproduce_push":
        cli_reproduce_push(args.localId)
    elif args.command == "reproduce_project":
        cli_reproduce_project(args.pname, getattr(args, "threads", 1))
    elif args.command == "report":
        cli_report(args.localId)
    elif args.command == "list":
        cli_list(args.pname)
    elif args.command == "check":
        cli_check(args.localId_project)
    elif args.command == "show":
        cli_show(args.localId)
    elif args.command == 'summary':
        cli_summary()
    elif args.command == "my_reproduce":
        cli_my_reproduce(args.localId)
    elif args.command == 'my_reproduce_all':
        cli_my_reproduce_all()
    elif args.command == 'my_reproduce_all_multithread':
        cli_my_reproduce_all_multithread(args.threads)
    elif args.command == 'srcmap':
        cli_srcmap()
if __name__ == "__main__":
    main()
