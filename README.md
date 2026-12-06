# H0SN-Configs

موتور کانفیگ اپلیکیشن **H0SN VPN** — هر ۳ ساعت به‌صورت خودکار (و هر وقت از منوی Actions دستی اجرا کنید):

1. کانفیگ‌ها را از منابع معتبر جمع می‌کند
2. همهٔ سرورها را با تست TCP فیلتر می‌کند (مرده‌ها حذف می‌شوند)
3. بهترین کاندیدها را با **اتصال واقعی Xray** تست می‌کند (درخواست HTTPS واقعی + اندازه‌گیری سرعت دانلود ۳ مگابایتی)
4. کانفیگ‌های تأییدشده را مرتب‌شده بر اساس سرعت واقعی منتشر می‌کند

## لینک‌های اشتراک (Subscription)

در هر کلاینت v2ray/xray (v2rayNG، H0SN VPN، V2Box، Hiddify، NekoBox، v2rayN) به‌عنوان Subscription اضافه کنید:

| فایل | لینک Raw (گیت‌هاب) | لینک jsDelivr (معمولاً در ایران باز می‌شود) |
| --- | --- | --- |
| همهٔ کانفیگ‌ها | `https://raw.githubusercontent.com/h095157490-spec/H0SN-Configs/main/sub/all.txt` | `https://cdn.jsdelivr.net/gh/h095157490-spec/H0SN-Configs@main/sub/all.txt` |
| فقط تأییدشده‌ها (پیشنهادی) | `https://raw.githubusercontent.com/h095157490-spec/H0SN-Configs/main/sub/verified.txt` | `https://cdn.jsdelivr.net/gh/h095157490-spec/H0SN-Configs@main/sub/verified.txt` |

> نسخهٔ Base64 و فایل‌های جداشدهٔ هر پروتکل (vmess/vless/trojan/ss) بعد از اولین اجرای موتور به‌صورت خودکار کنار همین فایل‌ها ساخته می‌شوند.

## منابع

- [0xRadikal/Free-v2ray-Configs](https://github.com/0xRadikal/Free-v2ray-Configs) — تست‌شده با درخواست پروکسی واقعی
- [ALIILAPRO/v2rayNG-Config](https://github.com/ALIILAPRO/v2rayNG-Config) — اعتبارسنجی ساعتی
- [mahdibland/V2RayAggregator](https://github.com/mahdibland/V2RayAggregator) — جمع‌آوری + تست ساعتی
- [MahanKenway/Freedom-V2Ray](https://github.com/MahanKenway/Freedom-V2Ray) — جمع‌آوری هر ۲ ساعت

## اپلیکیشن H0SN VPN

اپ اندروید بر پایهٔ هستهٔ Xray (شخصی‌سازی‌شده از v2rayNG — مجوز GPL-3.0 حفظ شده):
اشتراک‌های بالا از اولین اجرا به‌صورت پیش‌فرض داخل اپ هستن، با آپدیت خودکار و **تست پینگ و مرتب‌سازی خودکار بعد از هر آپدیت**.

## اجرای دستی موتور

```bash
curl -sL -o xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip && unzip xray.zip
python3 collector.py --verify 150 --max-out 200
```

## سلب مسئولیت

این کانفیگ‌ها از منابع عمومی اینترنت جمع‌آوری شده‌اند و کیفیت آن‌ها نوسان دارد. برای پایداری و سرعت واقعاً بالا، یک سرور شخصی (VPS ارزان با پروتکل VLESS+Reality) بهترین گزینه است.
