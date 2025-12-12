import requests
import os
from urllib.parse import urlparse
import nmap
from typing import List, Tuple
from requests.packages.urllib3.exceptions import InsecureRequestWarning
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import time

# 禁用SSL证书验证警告
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# ==================== XUI面板检测核心模块 ====================
class XUIPanelDetector:
    def __init__(self):
        # XUI面板特征关键词
        self.keywords = [
            "ant-design-vue", "vue.min.js", "themeSwitcher", "twoFactorCode",
            "登录", "欢迎", "面板设置", "/login", "/panel/"
        ]
        self.timeout = 10  # 请求超时时间

    def extract_ip_port(self, url: str) -> Tuple[str, str]:
        """从URL中提取IP和端口"""
        parsed = urlparse(url)
        ip = parsed.netloc.split(":")[0]
        port = str(parsed.port) if parsed.port else ("443" if parsed.scheme == "https" else "80")
        return ip, port

    def detect_single_url(self, url: str) -> Tuple[bool, str]:
        """检测单个URL是否为XUI面板，返回 (是否匹配, IP:端口)"""
        matched_keywords = set()
        valid_ip_port = ""

        try:
            response = requests.get(
                url,
                timeout=self.timeout,
                verify=False,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            if response.status_code != 200:
                return False, ""

            html_content = response.text.lower()
            # 匹配特征关键词，至少命中2个才判定为XUI面板
            for keyword in self.keywords:
                if keyword.lower() in html_content:
                    matched_keywords.add(keyword)

            if len(matched_keywords) >= 2:
                ip, port = self.extract_ip_port(url)
                valid_ip_port = f"{ip}:{port}"
                return True, valid_ip_port
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
            pass
        return False, ""

# ==================== XUI批量扫描器 ====================
class XUIScanner:
    def __init__(self, use_nmap: bool, max_workers=30):
        self.use_nmap = use_nmap  # 是否启用nmap端口扫描
        self.max_workers = max_workers  # 线程池大小
        self.results = []  # 最终检测到的XUI面板列表
        self.scanned_count = 0  # 已扫描目标数
        self.found_xui_count = 0  # 已发现XUI面板数
        self.start_time = None  # 扫描开始时间
        self.output_file = "xui_found.txt"  # 结果保存文件
        self.common_ports = [54321, 2053, 2087, 2096, 8443, 8080, 80, 443]  # XUI常见端口

    def scan_with_nmap(self, target: str) -> List[str]:
        """使用nmap扫描目标的常见XUI端口，返回开放的 IP:端口 列表"""
        if not self.use_nmap:
            return []
        
        nm = nmap.PortScanner()
        open_targets = []
        ports_str = ",".join(map(str, self.common_ports))

        try:
            # 扫描开放端口，跳过ping检测
            nm.scan(target, arguments=f"-p {ports_str} --open -Pn")
            for host in nm.all_hosts():
                if nm[host].state() == "up":
                    # 获取该主机开放的端口
                    open_ports = [p for p in nm[host]["tcp"] if nm[host]["tcp"][p]["state"] == "open"]
                    for port in open_ports:
                        open_targets.append(f"{host}:{port}")
        except Exception as e:
            print(f"[nmap扫描失败] {target} -> {str(e)}")
        return open_targets

    def generate_targets_with_ports(self, raw_targets: List[str]) -> List[str]:
        """生成带端口的目标列表（不使用nmap时，为每个IP拼接常见端口）"""
        targets_with_ports = []
        for target in raw_targets:
            # 判断是否是带端口的目标（如 192.168.1.1:8080）
            if ":" in target:
                targets_with_ports.append(target)
            else:
                # 纯IP，拼接常见端口
                for port in self.common_ports:
                    targets_with_ports.append(f"{target}:{port}")
        return targets_with_ports

    def detect_xui(self, target: str) -> None:
        """检测单个 IP:端口 是否为XUI面板"""
        try:
            ip, port = target.split(":")
            # 尝试HTTP和HTTPS两种协议
            for protocol in ["http", "https"]:
                test_url = f"{protocol}://{ip}:{port}"
                detector = XUIPanelDetector()
                is_xui, ip_port = detector.detect_single_url(test_url)
                if is_xui and ip_port not in self.results:
                    self.results.append(ip_port)
                    self.found_xui_count += 1
                    print(f"[✅ 发现XUI面板] {ip_port} ({protocol.upper()})")
                    print(f"      [安全提示] 该面板暴露在公网，请立即检查防火墙规则并修改默认密码！")
                    # 实时写入结果文件
                    with open(self.output_file, "a", encoding="utf-8") as f:
                        f.write(f"{ip_port}\n")
                    break  # 检测到后直接跳过另一种协议
        except Exception as e:
            pass
        finally:
            self.scanned_count += 1

    def print_scan_progress(self, total_targets: int):
        """定期打印扫描进度"""
        while self.scanned_count < total_targets:
            elapsed = time.time() - self.start_time
            if elapsed > 0:
                speed = self.scanned_count / elapsed
                remaining = (total_targets - self.scanned_count) / speed if speed else 0
                print(
                    f"\r[进度] 已扫描 {self.scanned_count}/{total_targets} | "
                    f"发现XUI {self.found_xui_count} | 速度 {speed:.1f} 目标/秒 | 剩余 {remaining:.1f} 秒",
                    end=""
                )
            time.sleep(2)

    def start_scan(self, raw_targets: List[str]):
        """启动批量扫描"""
        print("\n🚀 开始XUI面板扫描任务")
        print("=" * 60)
        # 清空结果文件
        open(self.output_file, "w").close()
        self.start_time = time.time()
        all_targets = []

        if self.use_nmap:
            # 启用nmap：先扫描开放端口，再检测
            print(f"[1/2] 启用nmap扫描 {len(raw_targets)} 个目标的开放端口...")
            with ThreadPoolExecutor(max_workers=10) as port_executor:
                future_to_target = {port_executor.submit(self.scan_with_nmap, t): t for t in raw_targets}
                for future in as_completed(future_to_target):
                    open_targets = future.result()
                    all_targets.extend(open_targets)
            # 去重
            all_targets = list(set(all_targets))
            print(f"[1/2 完成] nmap共发现 {len(all_targets)} 个开放端口目标")
        else:
            # 不启用nmap：直接拼接常见端口
            print(f"[1/1] 未启用nmap，为 {len(raw_targets)} 个目标拼接常见端口...")
            all_targets = self.generate_targets_with_ports(raw_targets)
            print(f"[准备完成] 共生成 {len(all_targets)} 个待检测目标（IP+常见端口）")

        # 开始检测XUI面板
        print(f"\n[检测阶段] 正在检测XUI面板特征...")
        self.start_time = time.time()
        # 启动进度打印线程
        progress_thread = threading.Thread(target=self.print_scan_progress, args=(len(all_targets),), daemon=True)
        progress_thread.start()

        with ThreadPoolExecutor(max_workers=self.max_workers) as detect_executor:
            detect_executor.map(self.detect_xui, all_targets)

        # 等待进度线程结束
        progress_thread.join()
        print("\n" + "=" * 60)
        print(f"扫描完成！共发现 {len(self.results)} 个XUI面板，结果已保存到 {self.output_file}")
        if len(self.results) > 0:
            print(f"\n[!] 重要安全建议：")
            print(f"    1. 请检查以上 {len(self.results)} 个面板是否为您授权的资产。")
            print(f"    2. 若非授权资产，请忽略；若为您的资产，请立即参考项目README中的加固方案进行修复。")
            print(f"    3. 核心措施：配置防火墙策略、修改强密码、启用双因素认证(2FA)。")
        

# ==================== 目标加载与主程序 ====================
def load_targets_from_file(file_path: str = "targets.txt") -> List[str]:
    """从targets.txt加载扫描目标（IP/CIDR/IP:端口）"""
    if not os.path.exists(file_path):
        print(f"\n[错误] 未找到目标文件 {file_path}")
        print("请在当前目录创建targets.txt，支持格式：")
        print("  - 单个IP：192.168.1.1")
        print("  - CIDR网段：10.0.0.0/24（仅启用nmap时有效）")
        print("  - IP:端口：192.168.1.1:8080")
        return []

    targets = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            # 跳过空行和注释行（#开头）
            if line and not line.startswith("#"):
                targets.append(line)
    
    if not targets:
        print(f"\n[警告] {file_path} 文件为空或仅包含注释行，请填写有效扫描目标")
        return []
    
    print(f"\n[成功] 从 {file_path} 加载 {len(targets)} 个扫描目标")
    return targets

def main():
    """主程序 - 包含合法授权确认 + nmap选择"""
    print("=" * 60)
    print("          XUI面板扫描工具 - 仅用于授权测试")
    print("=" * 60)
    print("⚠️  重要法律声明:")
    print("1. 本工具仅允许用于您拥有合法授权的网络资产检测")
    print("2. 未经授权扫描、检测他人服务器属于违法行为")
    print("3. 使用本工具产生的一切法律责任由使用者自行承担")
    print("=" * 60)
    
    # 强制确认授权
    while True:
        response = input("\n请输入 'YES' 以确认您已获得合法授权并同意以上条款: ")
        if response.strip().upper() == 'YES':
            break
        else:
            print("❌ 输入无效！您必须确认合法授权才能继续使用。")
    
    # 选择是否使用nmap
    while True:
        use_nmap_input = input("\n是否使用nmap进行端口扫描？(Y/N，默认Y): ").strip().upper()
        if use_nmap_input in ["Y", "N", ""]:
            use_nmap = use_nmap_input != "N"
            break
        else:
            print("❌ 输入无效！请输入 Y 或 N（不区分大小写）。")
    
    if use_nmap:
        print("\n📌 已选择启用nmap：将先扫描开放端口，再检测XUI面板（需提前安装nmap）")
    else:
        print("\n📌 已选择禁用nmap：将为每个IP拼接常见XUI端口直接检测")

    # 加载扫描目标
    targets = load_targets_from_file()
    if not targets:
        print("\n🚫 无有效扫描目标，程序退出。")
        return

    # 初始化扫描器并启动
    scanner = XUIScanner(use_nmap=use_nmap, max_workers=30)
    scanner.start_scan(targets)

if __name__ == "__main__":
    main()