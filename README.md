<div dir="rtl">

# NETIFAY


پنل تانل نتیفای ، پنل وب ساخت و مدیریت تانل بین سرور داخلی (ایران) و خارج — ۱۱ موتور تانل، لینک GRE / IPIP / 6to4 / AmneziaWG، کلاینت V2Ray / OpenVPN / WireGuard، سایت و گواهی SSL، بکاپ و راهنمای کامل داخل پنل. یک فایل پایتون، بدون پکیج اضافه.

**زبان‌ها:** فارسی · English · 中文 · Русский — [English](#english) · [中文](#中文) · [Русский](#русский)

## نصب (یک خط)

روی **هر دو سرور** (ایران و خارج) با کاربر root بزنید:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/NETplusiran/NETIFAY/main/install.sh)
```

پورت، مسیر مخفی، نام کاربری و رمز (حداقل ۸ کاراکتر) را وارد کنید؛ آدرس پنل نمایش داده می‌شود. بعد از نصب، منو همیشه با این دستور باز می‌شود:

```bash
netifay
```

| گزینه | کار |
|---|---|
| 1 | نصب / به‌روزرسانی از گیت‌هاب (تنظیمات و تانل‌ها حفظ می‌شوند) |
| 2 | نمایش آدرس پنل |
| 3 | تغییر نام کاربری و رمز |
| 4 | ری‌استارت پنل |
| 5 | لاگ پنل |
| 6 | حذف پنل (تانل‌ها، کلاینت‌ها و سایت‌ها کار می‌کنند و حذف نمی‌شوند) |
| 7 | روشن/خاموش کردن دسترسی وب از بیرون |
| 8 | روشن/خاموش کردن HTTPS |

**پیش‌نیاز:** Ubuntu 20.04 به بالا (توزیع‌های دبیان‌پایه با apt هم کار می‌کنند ولی کمتر تست شده‌اند)، دسترسی root، Python 3.8+. برای MPTCP و حالت «کل خروجی یک سرویس» کرنل 5.6+ و cgroup v2 (Ubuntu 22.04 به بالا) لازم است.

## موتورهای تانل

| موتور | جهت اتصال | حالت‌ها | مناسب برای |
|---|---|---|---|
| **Backhaul** (پیشنهادی، tcpmux) | خارج ← ایران | لینک، مستقیم، CDN کلادفلر | بیشتر سرورها، کاربر زیاد، پنهان کردن IP پشت CDN |
| **C-Tunnel 2.2.0** | مستقیم و معکوس در سطح ۴ | ۱۴ روش انتقال و ۸ روش کرنلی | TCP و UDP هم‌زمان |
| **WSTunnel** | هر دو جهت | لینک، مستقیم | WebSocket، HTTP/2 و WebTransport |
| **Rathole** | خارج ← ایران | لینک | سرور ضعیف، سبک‌ترین |
| **FRP** | خارج ← ایران | لینک، مستقیم | پایداری، kcp/quic برای خط پرافت |
| **Gost** | ایران ← خارج | لینک، مستقیم | ترنسپورت‌های متنوع (tls / grpc / ws / ...) |
| **Hysteria2** (+FEC، +Fake TCP) | ایران ← خارج | لینک، مستقیم | خط پرافت؛ با Fake TCP وقتی UDP بسته است |
| **Xray Reverse** (VLESS + REALITY، +MPTCP) | خارج ← ایران | لینک، مستقیم | بیشترین مخفی‌کاری؛ تجمیع چند IP |
| **iptables** | ایران ← خارج | لینک، مستقیم | کمترین سربار، بدون برنامه اضافه |
| **تانل DNS** (dnstt) | ایران ← خارج | مستقیم | اضطراری، وقتی فقط DNS باز است |
| **تانل ICMP** (pingtunnel) | ایران ← خارج | مستقیم | اضطراری، وقتی فقط پینگ باز است |

**نوع لینک شبکه:** GRE · IPIP · 6to4 · **AmneziaWG** (وایرگارد رمزنگاری‌شده و مبهم که DPI تشخیصش نمی‌دهد). لینک بر اساس دامنه ساخته می‌شود و با عوض شدن IP خودکار به‌روز می‌شود.

### C-Tunnel 2.2.0

در فرم C-Tunnel هر شماره پورت یک ردیف مشترک TCP و UDP دارد. ویرایش یا حذف ردیف روی هر دو پروتکل اعمال می‌شود. در لینک AmneziaWG پورت UDP لینک را به سرویس اختصاص ندهید. برای SIT و 6to4 حداقل MTU قابل تنظیم ۱۲۸۰ است. شبکهٔ داخلی /30 باید از آدرس‌های بیرونی و شبکهٔ میانی XGRE-IP جدا باشد. اگر تنظیمات قدیمی با این محدودیت‌ها ناسازگار باشند، قبل از ذخیره یا بازیابی آن‌ها را اصلاح کنید.

در ارتقا به ۳.۳.۱ پنل تنظیمات لینک‌های قدیمی را پس از بالا آمدن بازسازی می‌کند. سرویس‌های فعال C-Tunnel دارای لینک شبکه یا متد کرنلی و سرویس‌های دارای لینک AmneziaWG ممکن است یک بار ری‌استارت شوند. هر دو سمت را در یک بازهٔ نگهداری به‌روز کنید. وضعیت توقف دستی و زمان‌بندی‌ها حفظ می‌شوند. اگر بازسازی یک تانل خطا بدهد، جزئیات با عبارت `Link migration failed` در لاگ پنل ثبت می‌شود.

در حالت لینک، آدرس و همتای ارتباط C-Tunnel به IPهای داخلی محدود می‌شوند. در حالت مستقیم همچنان دسترسی به پورت شنونده را با فایروال سرور مدیریت کنید. در متدهای کرنلی برای آزمون سلامت به `ping` و اجازهٔ ICMP روی لینک نیاز است. بعد از ری‌استارت زمان‌بندی‌شده، تأیید نشدن همتا در لاگ با برچسب `netifay` ثبت می‌شود. در تست پورت، UDP بدون پاسخ برنامه نامشخص باقی می‌ماند.

از بخش هسته‌ها روی هر دو سرور نسخهٔ یکسان را نصب کنید. دانلود خودکار از انتشار `cores` همین مخزن انجام می‌شود. برای آپلود دستی [بستهٔ رسمی](https://github.com/CIAUB/C-Tunnel/releases/tag/v2.2.0) با نام `ctunnel-offline-amd64.zip`، `ctunnel-offline-arm64.zip` یا `ctunnel-offline-armv7.zip` را متناسب با سرور انتخاب کنید. پنل پس از بررسی SHA-256 فقط موتور و ابزار کرنل را نصب می‌کند. [سورس هسته و مجوز AGPL](https://github.com/CIAUB/C-Tunnel/tree/v2.2.0)

* روش‌های لایهٔ انتقال شامل `tcp, tcpmux, ws, wsmux, wss, wssmux, udp, udpmux, quic-datagram, game-kcp, rudp-fec, game-udp, game-fec, game-dup` هستند. در حالت معکوس خارج به ایران و در حالت مستقیم ایران به خارج متصل می‌شود. پورت، روش، جهت و توکن تصادفی حداقل ۱۶ کاراکتری در دو سمت یکسان باشند. هر پورت سرویس در ایران برای TCP و UDP باز می‌شود. PROXY v2 فقط برای سرویس TCP سازگار مناسب است.
* برای TLS و QUIC ابتدا شنونده را ذخیره و فرم ویرایش آن را باز کنید. اثر انگشت SHA-256 را از مسیری مطمئن به سمت اتصال‌گیرنده منتقل کنید. کلید خصوصی محلی در بکاپ تانل نیست. بعد از انتقال سرور یا تعویض کلید اثر انگشت را دوباره بررسی کنید.
* روش‌های بومی لینوکس شامل `6to4, ipip, gre, ip6gre, xgre, xgre-ip, vxlan, eoip` هستند. گزینه مستقیم را انتخاب کنید. آدرس‌های محلی و مقابل را در طرف دوم جابه‌جا کنید و دو میزبان یک شبکه خصوصی /30 آزاد را بدهید. برای IP6GRE از IPv6 استفاده کنید. برای هر لینک شناسه مجزا انتخاب کنید. شماره تانل در VXLAN پورت UDP است. این روش‌ها مستلزم دسترسی روت، پشتیبانی کرنل، iproute2 و iptables هستند و می‌توانند IP forwarding و قوانین NAT را تغییر دهند. توکن به‌تنهایی این لینک‌ها را رمزگذاری نمی‌کند.
* این ادغام ۲۲ روش را ارائه می‌دهد. عامل مستقل، تعویض خودکار مسیر و روش‌های تخصصی جعل و استتار در پنل فعال نشده‌اند.

## امکانات

- **مدیریت تانل:** ساخت، ویرایش (حتی تغییر پورت تانل)، کلون، حذف، ری‌استارت زمان‌بندی‌شده، لاگ، تست پینگ لینک و تست واقعی پورت‌ها تا سرویس مقصد
- **جلوگیری از تداخل:** پورت تکراری بین تانل‌ها، کلاینت‌ها، سایت‌ها و پورت پنل؛ شبکه داخلی تکراری؛ دو لینک هم‌نوع به یک سرور؛ دکمه «بررسی تداخل‌ها»
- **تانل تو در تو:** ایران ← سرور واسط ← چند پنل؛ IP پنل‌ها از ایران دیده نمی‌شود
- **کلاینت** (بدون سرور خارج، فقط با یک کانفیگ V2Ray / OpenVPN / WireGuard):
  - *فوروارد پورت* به پنلی که جای دیگری است؛ فقط همان پورت‌ها از VPN رد می‌شوند
  - *خروجی اینترنت* برای پنل فروش روی همین سرور (مثلا 3x-ui / سنایی): پورت SOCKS روی 127.0.0.1، یا کل خروجی سرویس x-ui؛ اگر کانفیگ قطع شود ترافیک از IP سرور نشت نمی‌کند
  - SSH، مسیر اصلی سرور و بقیه تانل‌ها دست نمی‌خورند
- **SSL و سایت پوششی:** گواهی Let's Encrypt با certbot (روش HTTP یا DNS کلادفلر با ساخت خودکار رکورد A) و یک سایت ظاهری با nginx روی دامنه؛ برای XHTTP / WS / gRPC / Trojan، fallback و REALITY با دامنه خودتان
- **گواهی معتبر برای خود پنل:** پنل روی `https://دامنه` بدون هشدار مرورگر؛ مستقیم یا پشت CDN کلادفلر (پورت پنل در صورت نیاز خودکار به یکی از پورت‌های مجاز کلادفلر عوض می‌شود)؛ تمدید خودکار
- **بکاپ و بازیابی** کانفیگ تانل‌ها با بررسی هسته هر تانل و بکاپ خودکار قبل از هر بازیابی
- **هسته‌ها** همه از همین مخزن نصب می‌شوند (تب «هسته»)؛ مناسب سرورهایی که دسترسی محدود دارند
- **به‌روزرسانی از داخل پنل:** از گیت‌هاب، یا آپلود دستی `netifay.py` برای سرورهای ایران؛ اعلان نسخه جدید در صفحه اول
- **صفحه نمای کلی:** تانل‌های فعال، نسخه پنل، آپتایم، ترافیک لحظه‌ای دانلود/آپلود، CPU، رم، دیسک و ترافیک هر تانل
- **ترافیک مصرفی سرور** در صفحه «نمای کلی»: امروز، دیروز، ۷ روز، این ماه و ماه قبل (ماه شمسی)، کل، با نمودار ۲۴ ساعت / ۷ روز / ۳۰ روز؛ از کارت شبکه اصلی خوانده می‌شود و با ری‌استارت و آپدیت از دست نمی‌رود
- **IP و شبکه** پایین «نمای کلی»: IP عمومی IPv4/IPv6 با کشور، شهر و دیتاسنتر، تشخیص NAT، گیت‌وی، DNS، کارت‌های شبکه و IPهای لینک هر تانل (با کلیک کپی می‌شود)
- **بهینه‌سازی شبکه** با یک کلیک (BBR، بافرهای بزرگ‌تر، محدودیت فایل‌ها)
- **فایروال و iptables** با یک کلیک: conntrack بزرگ‌تر با تایم‌اوت کوتاه، ماژول‌های کرنل، rp_filter نرم، باز کردن پورت‌ها در ufw / firewalld، MSS clamp؛ نگهبان پنل هر ۲۰ ثانیه قوانین را چک می‌کند و اگر ufw، داکر یا اسکریپت دیگری پاکشان کند خودکار برمی‌گرداند
- **راهنمای کامل داخل پنل:** انتخاب تانل مناسب، توضیح هر موتور، ترکیب تانل‌ها، عیب‌یابی و چک‌لیست
- **رابط چهار زبانه** (فارسی، انگلیسی، چینی، روسی) با ترجمه راهنما و پیام‌ها؛ تم روز و شب؛ سازگار با موبایل

## امنیت

- بعد از نصب **HTTPS را روشن کنید** (گزینه ۸) یا از تنظیمات برای پنل گواهی دامنه بگیرید.
- مسیر مخفی بگذارید و وقتی کارتان تمام شد دسترسی وب از بیرون را ببندید (گزینه ۷).
- پنل با دسترسی root اجرا می‌شود؛ رمز قوی انتخاب کنید. ورود ناموفق محدود می‌شود.
- کانفیگ‌ها، کلیدها و فایل‌های بکاپ فقط برای root قابل خواندن ذخیره می‌شوند؛ بکاپ‌ها شامل توکن تانل‌ها هستند، امن نگه‌شان دارید.
 
</div>

---

## English

**NETIFAY** is a web panel for building and managing tunnels between a domestic server (users connect to it) and an abroad server (the main service runs there). Pure Python 3, a single file, no pip packages.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/NETplusiran/NETIFAY/main/install.sh)
```

Run it on **both servers** as root. Afterwards open the menu with `netifay` (1 install/update · 2 show URL · 3 reset login · 4 restart · 5 logs · 6 uninstall, tunnels keep running · 7 external web access on/off · 8 HTTPS on/off).

Requirements: Ubuntu 20.04+ (other apt-based Debian systems should work but are less tested), root, Python 3.8+. MPTCP and the "whole service exit" client mode need kernel 5.6+ with cgroup v2 (Ubuntu 22.04+).

**Engines:** Backhaul (recommended, tcpmux; also Cloudflare CDN mode) · C-Tunnel 2.2.0 · WSTunnel · Rathole · FRP · Gost · Hysteria2 (+FEC via UDPspeeder, +Fake TCP via Phantun) · Xray Reverse (VLESS + REALITY, +MPTCP) · iptables · DNS tunnel (dnstt) · ICMP tunnel (pingtunnel).
**Network links:** GRE / IPIP / 6to4 / AmneziaWG (encrypted and obfuscated), built from domains and updated automatically when an IP changes.

**Features**
- Create, edit (including the tunnel port), clone, delete, scheduled restarts, logs, link ping test and real end-to-end port tests
- Conflict prevention across tunnels, clients, SSL sites and the panel port, plus a "Check conflicts" audit
- Nested (chained) tunnels through an intermediate server
- **Client** tab, with only a V2Ray / OpenVPN / WireGuard config and no abroad server of your own: forward ports to a panel elsewhere, or give a sales panel on the same server (e.g. 3x-ui) an internet exit (local SOCKS on 127.0.0.1, or all outgoing traffic of a systemd service). Nothing leaks from the server IP when the VPN drops; SSH and the default route are untouched.
- **SSL & decoy site:** Let's Encrypt via certbot (HTTP or Cloudflare DNS with automatic A record) and an nginx decoy website, for XHTTP / WS / gRPC / Trojan fallbacks and REALITY with your own domain
- **Panel certificate:** the panel itself on `https://your-domain` with a valid certificate, directly or behind Cloudflare CDN (the panel port is switched to a Cloudflare HTTPS port if needed); auto-renewal
- Backup and restore of tunnel configs, with a core check per tunnel and an automatic backup before every restore
- All cores installed from this repository; in-panel update from GitHub or by uploading `netifay.py`
- Overview page: active tunnels, panel version and update notice, uptime, live download/upload, CPU, RAM, disk, per-tunnel traffic
- Server traffic on the Overview page: today, yesterday, 7 days, this and last month, all time, with a 24 h / 7 d / 30 d chart; read from the main network card and kept across restarts
- IP & network at the bottom of the Overview page: public IPv4/IPv6 with country, city and provider, NAT detection, gateway, DNS, network interfaces and each tunnel's link IPs (click to copy)
- One-click network optimization (BBR, larger buffers, file limits)
- One-click firewall / iptables hardening: larger conntrack table with short timeouts, kernel modules, loose rp_filter, ports opened in ufw / firewalld, MSS clamping; a guard checks the rules every 20 s and restores them if ufw, Docker or another script removes them
- Complete in-panel guide; UI, guide and server messages in Persian, English, Chinese and Russian; day/night themes; mobile friendly

**Security:** turn on HTTPS (option 8) or a domain certificate right after installing, set a secret path, and close external web access when you are done (option 7). Configs, keys and backups are stored readable by root only.


---

## 中文

**NETIFAY** 是一个用于在国内服务器和国外服务器之间搭建和管理隧道的网页面板：单个 Python 文件，无需额外依赖。在**两台服务器**上以 root 运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/NETplusiran/NETIFAY/main/install.sh)
```

之后用 `netifay` 打开菜单。支持 Backhaul（推荐）、C-Tunnel、WSTunnel、Rathole、FRP、Gost、Hysteria2（FEC / Fake TCP）、Xray Reverse（VLESS + REALITY）、iptables、DNS 隧道和 ICMP 隧道；链路类型 GRE / IPIP / 6to4 / AmneziaWG。还提供客户端（V2Ray / OpenVPN / WireGuard）、SSL 与伪装站点、面板的有效证书（直连或 Cloudflare CDN）、备份与恢复以及完整的面板内指南。界面支持中文。安装后请立即开启 HTTPS（菜单选项 8）。

## Русский

**NETIFAY** — веб-панель для создания и управления туннелями между внутренним и зарубежным серверами: один файл Python, без дополнительных пакетов. Запустите на **обоих серверах** от root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/NETplusiran/NETIFAY/main/install.sh)
```

Затем откройте меню командой `netifay`. Движки: Backhaul (рекомендуется), C-Tunnel, WSTunnel, Rathole, FRP, Gost, Hysteria2 (FEC / Fake TCP), Xray Reverse (VLESS + REALITY), iptables, DNS- и ICMP-туннели; линки GRE / IPIP / 6to4 / AmneziaWG. Также есть клиент (V2Ray / OpenVPN / WireGuard), SSL и сайт-прикрытие, действительный сертификат для самой панели (напрямую или через Cloudflare CDN), резервное копирование и полное руководство в панели. Интерфейс на русском языке. Сразу после установки включите HTTPS (пункт меню 8).

---

### Cores

All cores are downloaded from this repository's release **`cores`**, which the `Update cores` GitHub Action fills from the official projects:
[rathole](https://github.com/rapiz1/rathole) ·
[Backhaul](https://github.com/Musixal/Backhaul) ·
[frp](https://github.com/fatedier/frp) ·
[gost](https://github.com/go-gost/gost) ·
[Hysteria](https://github.com/apernet/hysteria) ·
[Xray-core](https://github.com/XTLS/Xray-core) ·
[dnstt](https://www.bamsoftware.com/software/dnstt/) ·
[pingtunnel](https://github.com/esrrhs/pingtunnel) ·
[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) ([tools](https://github.com/amnezia-vpn/amneziawg-tools)) ·
[UDPspeeder](https://github.com/wangyu-/UDPspeeder) ·
[Phantun](https://github.com/dndx/phantun).
Each core keeps its own license.

The GRE-over-domain approach is based on [Musixal/Rathole-Tunnel](https://github.com/Musixal/Rathole-Tunnel).

### License

MIT — see [LICENSE](LICENSE).

---
Font: [Vazirmatn](https://github.com/rastikerdar/vazirmatn) by Saber Rastikerdar — SIL Open Font License 1.1 (bundled inside the panel, no external CDN).
