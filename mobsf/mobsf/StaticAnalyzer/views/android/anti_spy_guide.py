# -*- coding: utf_8 -*-
"""AntiSPY 抓包工具使用指导页面。

为每个抓包工具提供详细的中文使用指导（概述、前提条件、分步指导、注意事项），
通过 /anti_spy/guide/<slug>/ 访问。内容为静态指导，不要求登录。
"""
from django.http import Http404
from django.shortcuts import render

from mobsf.MobSF.utils import is_md5


def _step(title, description):
    return {'title': title, 'description': description}


GUIDES = {
    'burp-suite': {
        'slug': 'burp-suite',
        'name': 'Burp Suite',
        'category': '桌面代理',
        'official_url': 'https://portswigger.net/burp',
        'overview': (
            'Burp Suite 是功能最强的 Web 安全测试平台，内置高性能拦截代理。'
            '可以将手机流量通过电脑上的 Burp 代理转发，从而抓取、查看和修改 App 的 HTTP/HTTPS 请求。'
        ),
        'prerequisites': [
            '一台安装了 Burp Suite 的电脑（Windows / macOS / Linux）',
            '一部 Android 手机，与电脑连接同一 WiFi 网络',
            '电脑的局域网 IP 地址（用于在手机上配置代理）',
        ],
        'steps': [
            _step('安装并启动 Burp Suite',
                  '从 https://portswigger.net/burp 下载并安装 Burp Suite。启动后在顶部菜单选择 '
                  '"Proxy" -> "Options"，确认 "Proxy Listeners" 中监听了 8080 端口（默认）。'),
            _step('获取电脑局域网 IP',
                  '在电脑终端执行 ipconfig（Windows）或 ifconfig / ip addr（macOS/Linux），'
                  '记下局域网 IP，例如 192.168.1.100。'),
            _step('在手机上配置 HTTP 代理',
                  '手机连接同一 WiFi，进入 WiFi DETAILS -> HTTP Proxy，选择 "手动"，'
                  '服务器填写电脑局域网 IP，端口填写 8080。'),
            _step('安装并信任 Burp CA 证书',
                  '保持代理开启，在手机浏览器访问 http://burp/cert 下载 CA 证书，'
                  '然后到系统"设置 -> 安全 -> 从存储安装/CA 证书"中安装并信任。'),
            _step('开始抓包',
                  '回到 Burp 的 "Proxy" -> "Intercept" 开启拦截，再打开目标 App。'
                  'Burp 会拦截并显示所有 HTTP/HTTPS 请求，可查看、修改甚至转发。'),
        ],
        'notes': [
            'Android 7.0 及以上默认不信任用户证书，必须在 networkSecurityConfig 中允许，'
            '或使用支持用户证书的系统版本才能抓 HTTPS。',
            '如果 App 有 SSL Pinning，Burp 无法解密 HTTPS 流量，需要先绕过 pinning。',
            '抓包仅限授权测试，请勿用于非法目的。',
        ],
    },
    'mitmproxy': {
        'slug': 'mitmproxy',
        'name': 'mitmproxy / mitmweb',
        'category': '桌面代理',
        'official_url': 'https://mitmproxy.org',
        'overview': (
            'mitmproxy 是开源的交互式 HTTPS 代理工具，mitmweb 提供 Web 界面。'
            '支持 Python 脚本实现自动化抓包、修改和重放流量，非常适合批量分析。'
        ),
        'prerequisites': [
            '安装 Python 3.8+ 和 mitmproxy（pip install mitmproxy）',
            '一部 Android 手机，与电脑同一 WiFi',
        ],
        'steps': [
            _step('启动 mitmweb',
                  '在终端执行 mitmweb --listen-port 8080，浏览器打开显示的 Web 地址 '
                  '（默认 http://127.0.0.1:8081）即可在网页上查看流量。'),
            _step('配置手机代理',
                  '手机 WiFi 中设置 HTTP 代理为电脑局域网 IP，端口 8080。'),
            _step('安装 mitmproxy CA 证书',
                  '手机浏览器访问 http://mitm.it，选择 Android 并下载安装 CA 证书，'
                  '然后在系统设置中信任。'),
            _step('开始抓包并可编写脚本',
                  '打开目标 App 后在 mitmweb 中查看流量。如需自动化，可编写 Python 脚本 '
                  '（~/.mitmproxy/scripts/）实现请求修改、过滤或导出。'),
        ],
        'notes': [
            'mitmproxy 的 CA 证书安装后需要在系统设置中手动信任。',
            'HTTPS 流量能否解密取决于 App 是否启用 SSL Pinning。',
        ],
    },
    'owasp-zap': {
        'slug': 'owasp-zap',
        'name': 'OWASP ZAP',
        'category': '桌面代理',
        'official_url': 'https://www.zaproxy.org/',
        'overview': (
            'OWASP Zed Attack Proxy（ZAP）是开源的 Web 安全扫描器，内置代理解耦合代理，'
            '可以作为被动代理抓取 App 流量，并结合主动扫描发现安全漏洞。'
        ),
        'prerequisites': [
            '安装 OWASP ZAP（https://www.zaproxy.org/download/）',
            '一部 Android 手机，与电脑同一 WiFi',
        ],
        'steps': [
            _step('启动 ZAP 并配置代理',
                  '启动 ZAP，在 "Tools -> Options -> Local Proxy" 中确认代理监听 8080 端口。'),
            _step('配置手机代理',
                  '手机 WiFi 设置 HTTP 代理为电脑局域网 IP，端口 8080。'),
            _step('安装 ZAP CA 证书',
                  '手机浏览器访问电脑 IP:8080（ZAP 的代理地址），下载并安装 ZAP CA 证书，'
                  '然后在系统设置中信任。'),
            _step('开始抓包和扫描',
                  '打开目标 App 后在 ZAP 的 "History" 标签查看请求。'
                  '如需主动扫描，可对请求执行 "Attack" -> "Active Scan"。'),
        ],
        'notes': [
            'ZAP 的被动扫描会自动记录请求，适合长期监控。',
            'HTTPS 解密依赖于 App 是否信任用户证书及是否有 pinning。',
        ],
    },
    'fiddler': {
        'slug': 'fiddler',
        'name': 'Fiddler',
        'category': '桌面代理',
        'official_url': 'https://www.telerik.com/fiddler',
        'overview': (
            'Fiddler 是 Windows 平台上经典的 HTTP 调试代理，界面直观，'
            '支持抓取、修改和重放 HTTP/HTTPS 请求，适合 Windows 开发环境。'
        ),
        'prerequisites': [
            'Windows 电脑，安装 Fiddler Classic',
            '一部 Android 手机，与电脑同一 WiFi',
        ],
        'steps': [
            _step('启动 Fiddler',
                  '安装并启动 Fiddler，它会自动监听 8888 端口作为代理。'),
            _step('安装 Fiddler 根证书',
                  '在 Fiddler 的 "Tools -> Fiddler Options -> HTTPS" 中点击 '
                  '"Action -> Export Root Certificate to Desktop"，'
                  '将证书导出并发送到手机安装、信任。'),
            _step('配置手机代理',
                  '手机 WiFi 设置 HTTP 代理为电脑局域网 IP，端口 8888。'),
            _step('开始抓包',
                  '打开目标 App 后在 Fiddler 的 Web Sessions 列表中查看所有请求，'
                  '可 Inspect 查看详情、Compose 重新构造请求。'),
        ],
        'notes': [
            'Fiddler 仅支持 Windows，macOS/Linux 用户可考虑 Proxyman 或 mitmproxy。',
            'HTTPS 解密需要 App 信任用户证书且无有效 pinning。',
        ],
    },
    'proxyman': {
        'slug': 'proxyman',
        'name': 'Proxyman',
        'category': '桌面代理',
        'official_url': 'https://proxyman.com/',
        'overview': (
            'Proxyman 是 macOS 平台上的现代抓包代理工具，界面简洁，'
            '是 Charles 的有力替代，支持 HTTP/HTTPS 抓包和弱网模拟。'
        ),
        'prerequisites': [
            'macOS 电脑，安装 Proxyman（https://proxyman.com/)',
            '一部 Android 或 iOS 手机，与电脑同一 WiFi',
        ],
        'steps': [
            _step('启动 Proxyman',
                  '安装并启动 Proxyman，它会在后台监听代理端口（默认 6566或自定义）。'),
            _step('安装 Proxyman CA 证书',
                  '在 Proxyman 的 preferences 中导出 CA 证书，发送到手机并安装信任。'),
            _step('配置手机代理',
                  '手机 WiFi 设置 HTTP 代理为 Mac 的局域网 IP，端口为 Proxyman 监听端口。'),
            _step('开始抓包',
                  '打开目标 App 后在 Proxyman 的 Flows 列表中查看和筛选流量。'),
        ],
        'notes': [
            'Proxyman 仅支持 macOS。',
            '与其他代理工具一样，HTTPS 抓包取决于 App 的证书信任和 pinning 情况。',
        ],
    },
    'httpcanary': {
        'slug': 'httpcanary',
        'name': 'HttpCanary（汉信/鸿鸣）',
        'category': '手机端',
        'official_url': 'https://www.httpcanary.com/',
        'overview': (
            'HttpCanary 是移动端专用的抓包工具，无需电脑即可在手机上直接抓取 App 的 '
            'HTTP/HTTPS 流量，是Android/iOS 上使用最广泛的抓包利器。'
        ),
        'prerequisites': [
            '一部 Android 手机（推荐可 root 或可安装用户证书的系统）',
            'HttpCanary APK（官网或应用市场下载）',
        ],
        'steps': [
            _step('安装 HttpCanary',
                  '从官网或应用市场下载并安装 HttpCanary 到手机。'),
            _step('信任 HttpCanary CA 证书',
                  '打开 HttpCanary，按照指引安装其 CA 证书；'
                  '部分机型需要在"设置 -> 安全 -> 加密与凭据"中手动信任用户证书，'
                  '部分高版本系统可能需要 root 才能完全信任。'),
            _step('开启全局代理（如需）',
                  'HttpCanary 可以设置本地 VPN 代理，开启后所有应用流量都会经过它。'),
            _step('开始抓包',
                  '打开 HttpCanary 的主界面开始捕获，再打开目标 App，'
                  '所有 HTTP/HTTPS 请求会实时显示在列表中，可查看详情和导出。'),
        ],
        'notes': [
            'Android 7.0+ 系统对用户证书限制 更严格，部分 App 可能仍无法抓 HTTPS。',
            '如果 App 有 SSL Pinning，HttpCanary 也无法解密，需要先绕过 pinning。',
            'HttpCanary 的一些高级功能可能需要付费版本。',
        ],
    },
    'whalesys': {
        'slug': 'whalesys',
        'name': 'WhaleSys',
        'category': '手机端',
        'official_url': 'https://www.whalesys.com/',
        'overview': (
            'WhaleSys 是另一款手机端网络抓包工具，操作方式与 HttpCanary 相似，'
            '可在手机上直接捕获 App 的网络请求。'
        ),
        'prerequisites': [
            '一部 Android 手机',
            'WhaleSys 应用（官网或应用市场下载）',
        ],
        'steps': [
            _step('安装 WhaleSys',
                  '从官网或应用市场下载并安装 WhaleSys 到手机。'),
            _step('信任 CA 证书',
                  '按照 WhaleSys 的指引安装并信任其 CA 证书（可能需要系统设置中操作）。'),
            _step('开始抓包',
                  '打开 WhaleSys 开始捕获，再打开目标 App，请求会实时显示在列表中。'),
        ],
        'notes': [
            'WhaleSys 的功能和易用性可参考 HttpCanary，可二选一使用。',
            'HTTPS 抓包效果取决于 App 的证书信任和 pinning 情况。',
        ],
    },
    'wireshark': {
        'slug': 'wireshark',
        'name': 'Wireshark',
        'category': '原始包捕获',
        'official_url': 'https://www.wireshark.org/',
        'overview': (
            'Wireshark 是著名的网络协议分析器，可以捕获并深入分析底层网络数据包。'
            '它本身不做代理，需要配合代理工具或在 root/镜像环境中捕获流量。'
        ),
        'prerequisites': [
            '安装 Wireshark（https://www.wireshark.org/download/）',
            '能够捕获目标流量的网络环境（如配合代理、路由器镜像或 root 手机）',
        ],
        'steps': [
            _step('安装并选择接口',
                  '安装 Wireshark，启动后在 "Capture -> Options" 中选择要监听的网络接口。'),
            _step('开始捕获',
                  '点击开始捕获，Wireshark 会实时显示经过该接口的所有数据包。'),
            _step('配合代理抓取 App 流量',
                  '将手机流量通过代理转发到电脑后，Wireshark 可捕获代理端口上的流量；'
                  '或在 root 手机上直接捕获移动网络接口的数据包。'),
            _step('分析流量',
                  '使用显示过滤器如 http 或 tls 过滤出 Web 流量，'
                  '跟踪 TCP 流查看完整的 HTTP 请求和响应内容。'),
        ],
        'notes': [
            'Wireshark 对 HTTPS 流量默认只能看到加密数据，需要配合 SSL key log 或代理解密。',
            '在手机上直接捕获需要 root 权限或使用 VPN/代理转发。',
        ],
    },
    'tcpdump': {
        'slug': 'tcpdump',
        'name': 'tcpdump',
        'category': '原始包捕获',
        'official_url': 'https://www.tcpdump.org/',
        'overview': (
            'tcpdump 是命令行下的数据包捕获工具，功能强大但需要命令行操作和 root 权限，'
            '通常与 Wireshark 配合使用进行离线分析。'
        ),
        'prerequisites': [
            'Linux/Unix 环境或 root 后的 Android 手机',
            '一定的命令行使用经验',
        ],
        'steps': [
            _step('获取 root 权限',
                  'tcpdump 需要捕获原始网络包，必须在 root 环境或具有 CAP_NET_RAW 权限下运行。'),
            _step('执行捕获命令',
                  '在终端执行 sudo tcpdump -i any -s0 -w capture.pcap，'
                  '其中 -i any 监听所有接口，-s0 捕获完整包，-w 将包保存到文件。'),
            _step('生成并分析',
                  '停止捕获后，用 Wireshark 打开 capture.pcap 文件进行离线分析，'
                  '可按协议、端口或主机过滤流量。'),
        ],
        'notes': [
            'tcpdump 是命令行工具，对新手不友好，建议先用 Wireshark 的图形界面。',
            '在 Android 手机上直接运行 tcpdump 需要 root，且部分系统限制较多。',
        ],
    },
}


def anti_spy_guide(request, slug):
    """渲染 AntiSPY 抓包工具使用指导页面（公开访问，无敏感信息）。"""
    guide = GUIDES.get(slug)
    if guide is None:
        raise Http404(f'未知的工具指导: {slug}')
    # 从来源详情页传递的 md5，用于生成正确的"返回"链接
    from_md5 = request.GET.get('from', '')
    if not is_md5(from_md5):
        from_md5 = ''
    return render(request, 'static_analysis/anti_spy_guide.html', {
        'guide': guide,
        'from_md5': from_md5,
    })
