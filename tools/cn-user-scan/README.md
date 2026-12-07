# cn-user-scan

面向国内平台的用户名存在性扫描（类似 Sherlock）。  
只请求**公开主页/公开搜索接口**，判断用户名是否“看起来存在”，不登录、不破解、不抓隐私。

## 依赖

- Python 3.8+
- 仅标准库，无需 `pip install`

## 用法

```bash
# 在服务器上
cd tools/cn-user-scan
python3 cn_user_scan.py wushiqing

# 同时输出未找到 / 被拦截 / 不确定
python3 cn_user_scan.py wushiqing --print-all

# JSON
python3 cn_user_scan.py wushiqing --json

# 只查部分站点
python3 cn_user_scan.py wushiqing --site Gitee --site 知乎 --site Bilibili
```

## 结果含义

| 标记 | 状态 | 含义 |
|------|------|------|
| `[+]` | found | 较可能存在公开账号 |
| `[-]` | absent | 较可能不存在（需 `--print-all`） |
| `[!]` | blocked | 验证码 / WAF / 限流 |
| `[?]` | unknown | 响应不明确 |

`[+]` **不等于**同一个人，也不保证能看到详细资料；请点开链接人工确认。

## 覆盖站点

Gitee、GitCode、CSDN、博客园、思否、V2EX、开源中国、51CTO、掘金、知乎、豆瓣、简书、百度贴吧、Bilibili（昵称搜索）、酷安、Linux.do、LeetCode 中国、牛客、洛谷、微博。

> 小红书 / 抖音 / 微信通常需要登录态或浏览器环境，本工具暂不覆盖。

## 注意

- 在海外机器上，很多国内站会直接返回验证码；**建议在国内服务器运行**。
- 若环境变量里有坏掉的 `HTTP_PROXY`/`ALL_PROXY`（例如不可用的 SOCKS），请先 `unset`。
- 仅用于自我账号盘点、授权排查、公开信息调研等合法用途。
