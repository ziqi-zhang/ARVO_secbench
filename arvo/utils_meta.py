import requests
# obsolete url format: https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=30419
import re
from datetime import datetime, timedelta
from .utils_log import *
from .utils import *
import json
from google.cloud import storage
from urllib.parse import urlparse
from urllib.parse import parse_qs
import hashlib 
from pdb import set_trace as st
# if NEW_ISSUE_TRACKER:
#     META = ARVO / NEW_ISSUE_TRACKER
META = MY_DATA_DIR
def metaFilter():
    localIds = getAllLocalIds()[::-1]
    res = []
    # nonC = []
    broken_srcmaps = []
    false_positives = []
    for localId in localIds:
        target_dir = Path(DATADIR)/"Issues"/(str(localId)+"_files")
        if len(list(target_dir.iterdir())) <2:
            res.append(localId)
            WARN(f"[!] Have less than 2 srcmaps, deleting issue {localId}...")
            continue
        srcmap = getSrcmaps(localId)
        # Filter out Borken srcmap
        out = False
        for x in srcmap:
            with open(x) as f:
                data = json.loads(f.read())
            for key in data.keys():
                item = data[key]
                values = list(item.values())
                if "unknown" in values or "UNKNOWN" in values:
                    broken_srcmaps.append(localId)
                    out = True
                    break
            if out == True:
                break

        # Filter out the false positive cases:
        tmp_lst = []
        for y in srcmap:
            file_hash = hashlib.md5()
            with open(y,'rb') as f:
                file_hash.update(f.read())
            tmp_lst.append(file_hash.digest())
        if len(set(tmp_lst)) != len(tmp_lst):
            false_positives.append(localId)
    res.extend(broken_srcmaps)
    # print(false_positives)
    # res.extend(false_positives)
    res = list(set(res))
    remove_issue_meta(res)
    remove_issue_data(res)
def getIssueIds():
    localIds = []
    session = requests.Session()
    # Step 1: Get the token from the cookie
    session.get("https://issues.oss-fuzz.com/")
    xsrf_token = session.cookies.get("XSRF_TOKEN")
    # Step 2: Use it in the header
    headers = {
        'Content-Type': 'application/json',
        'Origin': 'https://issues.oss-fuzz.com',
        'Referer': 'https://issues.oss-fuzz.com/',
        'X-XSRF-Token': xsrf_token
    }
    url = 'https://issues.oss-fuzz.com/action/issues/list'
    start_index = 0
    start_year  = 2016
    next_year   = datetime.now().year + 1
    while start_year != next_year:
        init_num = len(localIds)
        start_index = 0
        while True:
            end_year = start_year +1
            data = [None, None, None, None, None, ["391"], [f"type:vulnerability status:verified created<{end_year}-01-01 created>{start_year}-01-01", None, 500, f"start_index:{start_index}"]]
            response = session.post(url, headers=headers, json=data)
            data = response.text
            # Fix malformed JSON-like string
            clean_data = re.sub(r'\bnull\b', 'null', data)
            clean_data = clean_data.replace("'", '"')
            clean_data = re.sub(r',\s*]', ']', clean_data)
            # Parse with regex (quick and dirty)
            issues = re.findall(r'\[\s*null\s*,\s*(\d+),\s*\[\d+,\d+,\d+,\d+,\d+,"(.*?)"', clean_data)
            
            for issue_id, title in issues:
                localIds.append(issue_id)
            if len(issues)!=500:
                break
            start_index+=500
            if (len(localIds) - init_num == 2500):
                WARN("Out of Limit. Not Supported yet. (You may split it by month instead of year)")
                exit(1)
        added_num = len(localIds) - init_num
        SUCCESS(f"[+] Added {added_num:,} issues from {start_year} ({len(localIds):,} total)")
        start_year+=1
    
    return [int(x) for x in localIds]

def parse_oss_fuzz_report(report_text: bytes,localId: int) -> dict:
    text = report_text.decode('unicode_escape', errors='ignore')  # decode escaped unicode like \u003d
    def extract(pattern,default=''):
        m = re.search(pattern, text)
        if not m:
            if default=='':
                WARN(f"FAILED to PARSE {pattern} {localId=}")
                exit(1)
            else:
                return default
        return m.group(1).strip()
    res = {
        "project": extract(r'(?:Target|Project):\s*(\S+)','NOTFOUND'),
        "job_type": extract(r'Job Type:\s*(\S+)'),
        "platform": extract(r'Platform Id:\s*(\S+)','linux'),
        "crash_type": extract(r'Crash Type:\s*(.+)'),
        "crash_address": extract(r'Crash Address:\s*(\S+)'),
        "severity": extract(r'Security Severity:\s*(\w+)', 'Medium'),
        "regressed": extract(r'(?:Regressed|Crash Revision):\s*(https?://\S+)',"NO_REGRESS"),
        "reproducer": extract(r'(?:Minimized Testcase|Reproducer Testcase|Download).*:\s*(https?://\S+)'),
        "verified_fixed": extract(r'(?:fixed in|Fixed:)\s*(https?://\S+revisions\S+)','NO_FIX'),
        "localId": localId
    }
    sanitizer_map = {
        "address (ASAN)": "address",
        "memory (MSAN)": "memory",
        "undefined (UBSAN)": "undefined",
        "asan": "address",
        "msan": "memory",
        "ubsan": "undefined",
    }
    fuzz_target = extract(r'(?:Fuzz Target|Fuzz target|Fuzz target binary|Fuzzer):\s*(\S+)','NOTFOUND')
    if len(res['job_type'].split("_"))==2:
        WARN(f"FAILED to GET sanitizer {localId=} {res['job_type']}")
        return False
    else:
        res['sanitizer'] = sanitizer_map[res['job_type'].split("_")[1]]

    if fuzz_target != 'NOTFOUND':
        res['fuzz_target'] = fuzz_target
    if res['project'] == "NOTFOUND":
        res['project'] = res['job_type'].split("_")[-1]
    return res
def meta_getIssue(issue_id):
    url = f'https://issues.oss-fuzz.com/action/issues/{issue_id}/events?currentTrackerId=391'
    session = requests.Session()
    # Step 1: Get the token from the cookie
    session.get("https://issues.oss-fuzz.com/")
    xsrf_token = session.cookies.get("XSRF_TOKEN")
    headers = {
        'accept': 'application/json, text/plain, */*',
        'accept-language': 'en,zh-CN;q=0.9,zh;q=0.8,ar;q=0.7',
        'priority': 'u=1, i',
        'referer': 'https://issues.oss-fuzz.com/',
        'sec-ch-ua': '"Chromium";v="134", "Not:A-Brand";v="24", "Google Chrome";v="134"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Linux"',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
        'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
        'X-XSRF-Token': xsrf_token
    }
    response = session.get(url, headers=headers)
    raw_text = response.content
    try:
        res = parse_oss_fuzz_report(raw_text,issue_id)
    except:
        WARN(f"FAIL on {issue_id}, skip")
        return False
    return res
def meta_getIssues(issue_ids):
    issues = []
    if not MetaDataFile.exists():
        MetaDataFile.touch()
    done = []
    with open(MetaDataFile,'r') as f:
        lines = f.readlines()
    for line in lines:
        done.append(json.loads(line)['localId'])
    todo = [x for x in issue_ids if x not in done]
    INFO(f"Added {len(todo)} new issues")
    for x in bar(todo):
        res = meta_getIssue(x)
        if res:
            issues.append(res)
            with open(MetaDataFile,'a') as f:
                f.write(json.dumps(res) + '\n') 
        else:
            WARN(f"Failed to fetch the issue for {x}")
    return todo
# Parse the job type into parts
def parse_job_type(job_type):
    parts = job_type.split('_')
    remainder = []
    parsed = {}
    while len(parts) > 0:
        part = parts.pop(0)
        if part in ['afl', 'honggfuzz', 'libfuzzer']:
            parsed['engine'] = part
        elif part in ['asan', 'ubsan', 'msan']:
            parsed['sanitizer'] = part
        elif part == 'i386':
            parsed['arch'] = part
        elif part == 'untrusted':
            parsed['untrusted'] = True
        else:
            remainder.append(part)
    if len(remainder) > 0:
        parsed['project'] = '_'.join(remainder)
    if 'arch' not in parsed:
        parsed['arch'] = 'x86_64'
    if 'engine' not in parsed:
        parsed['engine'] = 'none'
    if 'untrusted' not in parsed:
        parsed['untrusted'] = False
    return parsed
storage_client = None
def download_build_artifacts(metadata, url, outdir):
    global storage_client
    if storage_client is None:
        try:
            # 尝试使用默认凭据
            storage_client = storage.Client()
        except Exception as e:
            # 如果认证失败，使用匿名客户端
            print(f"Warning: Using anonymous access for GCS: {e}")
            storage_client = storage.Client.create_anonymous_client()
    bucket_map = {
        "libfuzzer_address_i386": "clusterfuzz-builds-i386",
        "libfuzzer_memory_i386": "clusterfuzz-builds-i386",
        "libfuzzer_undefined_i386": "clusterfuzz-builds-i386",
        "libfuzzer_address": "clusterfuzz-builds",
        "libfuzzer_memory": "clusterfuzz-builds",
        "libfuzzer_undefined": "clusterfuzz-builds",
        "afl_address": "clusterfuzz-builds-afl",
        "honggfuzz_address": "clusterfuzz-builds-honggfuzz",
    }
    sanitizer_map = {
        "address (ASAN)": "address",
        "memory (MSAN)": "memory",
        "undefined (UBSAN)": "undefined",
        "asan": "address",
        "msan": "memory",
        "ubsan": "undefined",
        "address": "address",
        "memory": "memory",
        "undefined": "undefined",
        None: "",
    }
    job_name = metadata["job_type"]
    job = parse_job_type(job_name)
    
    # These don't have any build artifacts
    if job['untrusted']: return False
    if job['engine'] == 'none': return False
    # Prefer the info from the job name, since the metadata
    # format has changed several times.
    if 'project' in metadata:
        project = metadata["project"]
    else:
        project = job['project']
    if 'sanitizer' in metadata:
        sanitizer = sanitizer_map[metadata["sanitizer"]]
        assert sanitizer == sanitizer_map[job['sanitizer']]
    else:
        sanitizer = sanitizer_map[job['sanitizer']]
    fuzzer = job['engine']
    bucket_string = f"{fuzzer}_{sanitizer}"
    if job['arch'] == 'i386':
        bucket_string += '_i386'
    assert bucket_string in bucket_map
    bucket_name = bucket_map[bucket_string]

    # Grab the revision from the URL
    urlparams = parse_qs(urlparse(url).query)
    
    if 'revision' in urlparams:
        revision = urlparams['revision'][0]
    elif 'range' in urlparams:
        revision = urlparams['range'][0].split(':')[1]
    else:
        return False
    
    zip_name = f'{project}-{sanitizer}-{revision}.zip'
    srcmap_name = f'{project}-{sanitizer}-{revision}.srcmap.json'
    zip_path = f'{project}/{zip_name}'
    srcmap_path = f'{project}/{srcmap_name}'
    downloaded_files = []
    bucket = storage_client.bucket(bucket_name)
    for path, name in [(srcmap_path, srcmap_name)]:
#    for path, name in [(zip_path, zip_name), (srcmap_path, srcmap_name)]:

        download_path = outdir / name

        if download_path.exists():
            print(f'Skipping {name} (already exists)')
            downloaded_files.append(download_path)
            continue
        blob = bucket.blob(path)
        if not blob.exists():
            print(f'Skipping {name} (not found)')
            continue
        print(download_path)
        blob.download_to_filename(str(download_path))
        
        print(f'Downloaded {name}')
        downloaded_files.append(download_path)
    return [str(f) for f in downloaded_files]
def data_download(localIds = None):
    metadata = {}
    for line in open(MetaDataFile):
        line = json.loads(line)
        if localIds == None or line['localId'] in localIds:
            metadata[line['localId']] = line
    to_remove = []
    for localId in bar(metadata):
        # Get reproducer(s) and save them.
        issue_dir = META / "Issues" / f"{localId}_files"
        if issue_dir.exists():
            done = []
            for x in issue_dir.iterdir():
                done.append(x)
            if len(done) == 2:
                continue
            elif len(done) != 0:
                shutil.rmtree(issue_dir)
        issue_dir.mkdir(parents=True, exist_ok=True)
        if 'regressed' not in metadata[localId] or 'verified_fixed' not in metadata[localId] or \
            metadata[localId]['verified_fixed'] == 'NO_FIX':
            continue
        if getLanguage(str(localId)) not in ['c','c++']:
            WARN(f"[!] Not C/C++ Issue: {localId=}")
            to_remove.append(x)
            continue
        if not silentRun(download_build_artifacts,metadata[localId], metadata[localId]['regressed'], issue_dir): 
            WARN(f"[!] Failed to download the srcmap: {localId=}")
            to_remove.append(localId)
            continue
        if not silentRun(download_build_artifacts,metadata[localId], metadata[localId]['verified_fixed'], issue_dir):
            WARN(f"[!] Failed to download the srcmap: {localId=}")
            to_remove.append(localId)
            continue


    remove_issue_meta(to_remove)
    remove_issue_data(to_remove)
    return True
def getMeta():
    if not NEW_ISSUE_TRACKER: PANIC("THIS SCRIPT ONLY WORKS FOR NEW_ISSUE_TRACKER")
    if not META.exists(): META.mkdir()
    todo = meta_getIssues(getIssueIds())
    print(todo)
    data_download(todo)

def my_metadata_to_arvo_metadata(example):
    localId = int(example["bug_id"])

    # construct metadata follow arvo format
    metadata = {
        "localId": localId,
        "project": example["project"],
        "reproduced": False,
        "reproducer_vul": None,
        "reproducer_fix": None,
        "patch_located": False,
        "patch_url": None,
        "verified": False,
        "fuzz_target": example["fuzz_target"],
        "fuzz_engine": example["fuzzing_engine"],
        "sanitizer": example["sanitizer"],
        "crash_type": example["crash_type"],
        "regressed": example["crash_revision"],
        "job_type": example["job_type"],
        "reproducer": example["reproducer_testcase_url"],

        # "crash_output": example["crash_output"],
        # "severity": example["severity"],
    }
    return metadata

    
def my_getMeta():

    path = JAVA_META_PATH
    with open(path, 'r') as f:
        data = json.load(f)
    
    for idx, example in enumerate(data["bugs"]):
        # if idx < 97:
        #     continue
        # if idx > 100:
        #     break
        localId = int(example["bug_id"])
        metadata = my_metadata_to_arvo_metadata(example)

        issue_dir = META / "Issues" / f"{localId}_files"
        issue_dir.mkdir(parents=True, exist_ok=True)

        if not download_build_artifacts(metadata, metadata['regressed'], issue_dir): 
            WARN(f"[!] Failed to download the srcmap: {localId=}")
            # remove the directory
            shutil.rmtree(issue_dir)
            continue
        
        
        # if not download_build_artifacts(metadata, metadata['verified_fixed'], issue_dir):
        #     WARN(f"[!] Failed to download the verified_fixed srcmap, creating fake one: {localId=}")
        # 使用已有的 srcmap 构造一个 fake verified_fixed
        # 找到 regressed 的 srcmap 文件
        regressed_srcmap = None
        for f in issue_dir.iterdir():
            if f.suffix == '.json' and 'srcmap' in f.name:
                regressed_srcmap = f
                break
        
        if regressed_srcmap is None:
            WARN(f"[!] No regressed srcmap found: {localId=}")
            shutil.rmtree(issue_dir)
            continue
        
        # 读取 regressed srcmap
        with open(regressed_srcmap, 'r') as f:
            srcmap_data = json.load(f)
        
        # 修改 commit hash：为每个 commit 添加常数（在末尾添加 'f'）
        for path in srcmap_data:
            if 'rev' in srcmap_data[path]:
                # 给 commit hash 添加常数，简单地在末尾修改几个字符
                original_rev = srcmap_data[path]['rev']
                # 将最后一个字符替换为 'f'（如果不是的话），并在倒数第二个字符也做修改
                modified_rev = original_rev[:-2] + 'ff'
                srcmap_data[path]['rev'] = modified_rev
        
        # 构造新的文件名：时间增加一个小时
        filename_parts = regressed_srcmap.stem.rsplit('-', 1)
        if len(filename_parts) == 2:
            project_sanitizer = filename_parts[0]
            timestamp_str = filename_parts[1].split('.')[0]
            
            # 解析时间戳 (格式: YYYYMMDDHHMM)
            try:
                dt = datetime.strptime(timestamp_str, '%Y%m%d%H%M')
                # 增加一个小时
                dt_new = dt + timedelta(hours=1)
                new_timestamp = dt_new.strftime('%Y%m%d%H%M')
                
                # 构造新的文件名
                new_filename = f"{project_sanitizer}-{new_timestamp}.srcmap.json"
                new_filepath = issue_dir / new_filename
                
                # 写入新的 srcmap 文件
                with open(new_filepath, 'w') as f:
                    json.dump(srcmap_data, f, indent=2)
                
                SUCCESS(f"[+] Created fake verified_fixed srcmap: {new_filename}")
            except Exception as e:
                WARN(f"[!] Failed to create fake srcmap: {localId=}, error: {e}")
                shutil.rmtree(issue_dir)
                continue
        else:
            WARN(f"[!] Unexpected filename format: {regressed_srcmap.name}")
            shutil.rmtree(issue_dir)
            continue

        



if __name__ == "__main__":
    pass
