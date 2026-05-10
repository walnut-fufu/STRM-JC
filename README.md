# STRM 媒体健康检查工具

面向 Emby / Jellyfin 等媒体库的 STRM 链接健康检查、备份、删除和恢复工具。

## 项目信息

- 作者：walnut
- 联系方式：alnutw9@gmail.com
- 使用许可：仅允许个人学习、研究和自用
- 禁止商业行为：未经作者书面许可，禁止售卖、打包收费、代部署收费、商业托管、SaaS 服务、集成进商业产品或以本项目获取商业收益

## 功能简介

STRM 文件通常只有一行 URL，指向云盘、网盘或其他远程媒体资源。当远程资源失效后，媒体库里仍可能保留条目，但播放会失败。

本工具可以批量扫描 `.strm` 文件并检测链接状态：

- 正常：`200 / 206 / 301 / 302 / 304 / 403`
- 和谐：`404 / 410`
- 可疑：超时、连接失败、`5xx`、`429`、空文件、无法读取等

主要能力：

- Web 可视化管理面板
- 文件系统模式扫描本地 STRM 目录
- Emby API 模式读取媒体路径
- 并发检测、超时、重试、GET 兜底
- 历史任务和断点续跑
- 复核、备份、恢复
- 删除 STRM 文件
- 删除作品文件夹并备份图片、NFO 等元数据
- 删除后自动同步更新链接结果、文件夹分析和工作站统计
- 备份文件管理

## 一键部署

Ubuntu / Debian 服务器可以执行：

```bash
curl -fsSL https://hxjc.walnut.lat/install.sh | sudo bash
```

首次运行会要求设置网页访问密码/令牌，并部署到：

```text
/opt/strm-health
```

二次运行管理命令：

```bash
sudo bash /opt/strm-health/install.sh
```

菜单包含：

```text
1. 启动服务
2. 关闭服务
3. 查看当前访问令牌
4. 重置访问令牌
5. 重启服务
6. 查看服务状态
0. 退出
```

## 手动运行

```bash
python3 strm_health_web.py --host 0.0.0.0 --port 8765 --token "你的复杂密码" --no-browser
```

浏览器访问：

```text
http://服务器IP:8765/?token=你的复杂密码
```

Windows 也可以运行：

```powershell
python .\strm_health_web.py --host 0.0.0.0 --port 8765 --token "你的复杂密码" --no-browser
```

## 使用流程

1. 打开 Web 页面
2. 选择文件系统模式或 Emby API 模式
3. 填写 STRM 根目录或 Emby 信息
4. 开始扫描并检测
5. 查看正常、和谐、可疑结果
6. 对可疑或和谐链接复核
7. 确认后备份或删除 STRM
8. 如需清理整部作品，进入文件夹分析删除对应文件夹
9. 删除后到 Emby 后台重新扫描媒体库

## 安全机制

- 删除正常分类会被拒绝
- 删除前会先备份
- 删除前二次审查可由用户选择开启或关闭
- 删除后会同步更新任务数据库和网页结果
- 整文件夹删除有扫描根目录保护
- 备份可恢复
- 默认运行数据保存在 `.strm_health/`

## 测试

```bash
python3 -m py_compile strm_health_web.py test_strm_health_web.py
python3 test_strm_health_web.py
```

最近一次测试：

```text
Ran 21 tests
OK
```

## 文件说明

```text
strm_health_web.py       主程序，包含 Web 页面、API、扫描检测、备份删除恢复逻辑
test_strm_health_web.py  自动化测试文件
install.sh               Ubuntu / Debian 一键部署脚本
项目说明.md              完整项目说明
部署说明.md              简短部署说明
LICENSE                  非商业使用许可说明
strm_tool.py             旧版命令行脚本，保留未动
```

## 重要提醒

本工具包含删除、备份和恢复功能。请先用小目录测试，确认检测分类和删除行为符合预期后，再用于真实媒体库。

删除文件夹会同时删除该文件夹内的 STRM、图片、NFO 等元数据，但会先完整备份。删除备份文件后，无法再通过该备份恢复。

服务器开放到公网时必须使用强 token，并建议通过防火墙限制访问来源。

## 许可

本项目仅允许个人学习、研究和自用。

未经作者 walnut 书面许可，禁止任何商业行为。详细条款见 [LICENSE](LICENSE)。
