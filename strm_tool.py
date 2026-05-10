#!/usr/bin/env python3
"""
STRM 链接检测 + 批量清理工具 (防误判版)
特性: 死链自动重试3次、超时保护、断点续传、备份删除
用法:
  python3 strm_tool.py check /media/xxx
  python3 strm_tool.py clean /media/xxx
  python3 strm_tool.py clean /media/xxx --force
"""

import os
import sys
import time
import json
import asyncio
import aiohttp
from datetime import datetime

CONCURRENCY = 200
TIMEOUT = aiohttp.ClientTimeout(total=20)
MAX_RETRIES = 3            # 死链最多重试3次
RETRY_DELAY = 2            # 重试间隔秒数
PROGRESS_FILE = ".strm_check_progress.json"
BACKUP_DIR = "strm_deleted_backup"

results = {}        # url -> final_status
retry_count = {}    # url -> retry_times
all_strm_files = []

def log(msg):
    t = datetime.now().strftime('%H:%M:%S')
    print(f"[{t}] {msg}")

def is_dead_final(status):
    """判断是否确实死亡 - 只有404/410是确定死，其他标记可疑"""
    if isinstance(status, int):
        if status in (404, 410):
            return True, "已和谐(404/410)"
        elif status in (200, 206, 301, 302, 304, 403):
            return False, "存活"
        else:
            return True, f"HTTP {status}"
    else:
        # 字符串错误信息 - 超时、连接拒绝等
        return True, str(status)

def is_alive(status):
    if isinstance(status, int):
        return status in (200, 206, 301, 302, 304, 403)
    return False

async def check_url(session, url, sem, retry=0):
    """检测单条URL，支持重试"""
    async with sem:
        for attempt in range(1 + retry):
            try:
                async with session.head(url, allow_redirects=True, timeout=TIMEOUT) as resp:
                    status = resp.status
                    # 只有404/410才立即判定死亡，其他情况重试
                    if status in (200, 206, 301, 302, 304, 403):
                        return url, status
                    elif status in (404, 410):
                        # 这些是确定的，不用重试
                        return url, status
                    else:
                        # 5xx等服务器错误，重试
                        if attempt < retry:
                            await asyncio.sleep(RETRY_DELAY * (attempt + 1))
                        continue
            except (asyncio.TimeoutError, aiohttp.ClientError, OSError) as e:
                # 网络类错误，重试
                if attempt < retry:
                    wait = RETRY_DELAY * (attempt + 1)
                    await asyncio.sleep(wait)
                else:
                    return url, f"TIMEOUT:{str(e)[:40]}"
            except Exception as e:
                return url, f"ERROR:{str(e)[:40]}"
        # 重试完还是不行
        return url, status

def scan_strm(media_dir):
    log(f"扫描目录: {media_dir}")
    files = []
    for root, _, names in os.walk(media_dir):
        for name in names:
            if name.endswith('.strm'):
                path = os.path.join(root, name)
                try:
                    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                        url = f.readline().strip()
                    if url:
                        files.append((path, url))
                        if len(files) % 50000 == 0:
                            log(f"已扫描 {len(files)} 个...")
                except:
                    pass
    return files

async def run_check(media_dir):
    global results, all_strm_files
    all_strm_files = scan_strm(media_dir)
    total = len(all_strm_files)
    log(f"共 {total} 个STRM文件")
    if total == 0:
        return

    # 恢复进度
    if os.path.exists(PROGRESS_FILE):
        with open(PROGRESS_FILE) as f:
            progress = json.load(f)
        if progress.get("total") == total:
            results = progress["results"]
            log(f"恢复进度: {len(results)}/{total} ({len(results)*100//total}%)")

    pending = [(f, u) for f, u in all_strm_files if u not in results]
    if not pending:
        log("全部已完成！")
        return

    sem = asyncio.Semaphore(CONCURRENCY)
    connector = aiohttp.TCPConnector(limit=CONCURRENCY, limit_per_host=20)

    log(f"开始检测: {len(pending)} 个待检 (重试{MAX_RETRIES}次)")
    start = time.time()
    
    async with aiohttp.ClientSession(connector=connector, timeout=TIMEOUT) as session:
        batch_size = CONCURRENCY * 5
        for i in range(0, len(pending), batch_size):
            batch = pending[i:i + batch_size]
            tasks = [check_url(session, url, sem, retry=MAX_RETRIES) for _, url in batch]
            batch_results = await asyncio.gather(*tasks)
            
            for url, status in batch_results:
                results[url] = status
            
            checked = len(results)
            alive = sum(1 for v in results.values() if is_alive(v))
            dead = checked - alive
            elapsed = time.time() - start
            rate = checked / elapsed if elapsed > 0 else 0
            remaining = (total - checked) / rate if rate > 0 else 0
            
            log(f"[{checked}/{total} {checked*100//total}%] "
                f"✅{alive} 💀{dead} ⏱{elapsed/60:.0f}分 ⟳{remaining/60:.0f}分")
            
            # 每批存进度
            with open(PROGRESS_FILE, 'w') as f:
                json.dump({"total": total, "results": results}, f)

def generate_and_report(media_dir, action):
    """生成报告并处理"""
    total = len(all_strm_files)
    
    # 分类统计
    alive_list = []
    dead_list = []     # 确定死亡
    suspicious = []    # 不确定的（超时等）
    
    for filepath, url in all_strm_files:
        status = results.get(url, "unknown")
        is_dead, reason = is_dead_final(status)
        if is_alive(status):
            alive_list.append((filepath, url, status))
        elif isinstance(status, int) and status in (404, 410):
            dead_list.append((filepath, url, status, reason))
        else:
            suspicious.append((filepath, url, status, reason))
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    dead_file = f"strm_dead_{timestamp}.txt"
    suspicious_file = f"strm_suspicious_{timestamp}.txt"
    
    # 确定死链
    with open(dead_file, 'w') as f:
        for fp, url, status, reason in dead_list:
            f.write(f"{fp} | {status}\n")
    
    # 可疑列表
    with open(suspicious_file, 'w') as f:
        for fp, url, status, reason in suspicious:
            f.write(f"{fp} | {reason} | {url}\n")
    
    alive = len(alive_list)
    dead = len(dead_list)
    susp = len(suspicious)
    
    print()
    print("╔══════════════════════════════════════════╗")
    print(f"║  🏁 检测完成！")
    print(f"║  📁 总计: {total}")
    print(f"║  ✅ 存活: {alive}")
    print(f"║  💀 确定死亡(404/410): {dead}")
    print(f"║  ⚠️  可疑(超时/网络错误): {susp}")
    print(f"║  📊 总和谐率: {(dead+susp)*100//total if total else 0}%")
    print(f"║")
    print(f"║  💀 确定死亡: {dead_file} ({dead}条)")
    print(f"║  ⚠️  待复核: {suspicious_file} ({susp}条)")
    print("╚══════════════════════════════════════════╝")
    
    # 如果不确定的有一定比例，提示用户
    if susp > 0 and susp > dead * 0.5:
        print(f"\n⚠️  可疑文件较多 ({susp}条)，可能是当前网络不稳定")
        print(f"   建议把 {suspicious_file} 里的URL手动抽查几个再决定")
    
    return dead_list, suspicious, dead_file, suspicious_file

def delete_files(file_list, label="死链", force=False):
    """批量删除文件"""
    if not file_list:
        print(f"✅ 没有{label}需要删除")
        return

    print(f"\n⚠️  即将删除 {len(file_list)} 个{label}STRM文件")
    
    # 预览
    for fp, _, _, reason in file_list[:10]:
        print(f"  💀 {fp}")
        print(f"     原因: {reason}")
    if len(file_list) > 10:
        print(f"  ... 还有 {len(file_list)-10} 个")
    
    if not force:
        confirm = input(f"\n确定删除这 {len(file_list)} 个文件? (yes/no): ")
        if confirm.lower() not in ('y', 'yes'):
            print("已取消")
            return 0, 0

    backup_path = f"{BACKUP_DIR}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    deleted = 0
    errors = 0

    for item in file_list:
        filepath = item[0]
        try:
            rel = filepath.lstrip('/').replace('/', '_').replace('\\', '_')
            backup_file = os.path.join(backup_path, rel)
            os.makedirs(os.path.dirname(backup_file), exist_ok=True)
            with open(backup_file, 'w') as f:
                f.write(f"ORIG: {filepath}\nURL: {item[1]}\nSTATUS: {item[2]}\nREASON: {item[3]}\n")
            
            os.remove(filepath)
            deleted += 1
            
            parent = os.path.dirname(filepath)
            if os.path.isdir(parent) and not os.listdir(parent):
                try:
                    os.rmdir(parent)
                except:
                    pass
        except Exception as e:
            print(f"  ❌ 失败: {filepath} - {e}")
            errors += 1

    print(f"\n✅ 已删除: {deleted} 个")
    if errors:
        print(f"⚠️  失败: {errors} 个")
    print(f"📦 备份: {backup_path}/")
    return deleted, errors

def main():
    if len(sys.argv) < 3:
        print("用法:")
        print("  python3 strm_tool.py check /media/xxx           # 仅检测")
        print("  python3 strm_tool.py clean /media/xxx           # 只删确定死亡(404/410)")
        print("  python3 strm_tool.py clean /media/xxx --all     # 删全部(含可疑)")
        print("  python3 strm_tool.py clean /media/xxx --force   # 跳过确认")
        sys.exit(1)

    action = sys.argv[1]
    media_dir = sys.argv[2]
    force = "--force" in sys.argv
    delete_all = "--all" in sys.argv

    # 1. 检测（带重试）
    asyncio.run(run_check(media_dir))
    
    # 2. 生成报告
    dead_list, suspicious, dead_file, susp_file = generate_and_report(media_dir, action)

    # 3. 删除
    if action == "clean":
        # 先删除确定的死链
        d, _ = delete_files(dead_list, "确定死亡(404/410)", force)
        
        # 如果用户要求删除可疑的
        if delete_all and suspicious:
            print(f"\n⚠️  你还要求删除 {len(suspicious)} 个可疑文件")
            delete_files(suspicious, "可疑", force)
        elif suspicious:
            print(f"\n⚠️  还有 {len(suspicious)} 个可疑文件未处理")
            print(f"   查看: {susp_file}")
            print(f"   确认没问题后执行: python3 strm_tool.py clean {media_dir} --all")
        
        # 清理提示
        if d > 0:
            print(f"\n📋 删除后建议立即去Emby:")
            print(f"   控制台 → 媒体库 → 扫描媒体文件（勾选检测缺失文件）")
            print(f"   这样Emby会自动移除已删条目的元数据")

    # 清理断点
    if os.path.exists(PROGRESS_FILE):
        os.remove(PROGRESS_FILE)

if __name__ == "__main__":
    main()
