# حارس الشبكة — NetGuard Admin (AR / EN)

تطبيق محلي ثنائي اللغة (**عربي RTL ↔ إنجليزي LTR**) لإدارة راوتر المنزل بحساب **أدمن واحد ورئيسي فقط**، بدون أي مكتبات خارجية (`Python 3` + `SQLite` + `HTML/CSS/JS` تعمل Offline).

A bilingual (**Arabic RTL ↔ English LTR**), zero-dependency local home router monitor & control console designed for a **sole main admin** account.

---

## المميزات الأساسية والجديدة | Core & New Features
- **عربي وإنجليزي فوري (`AR / EN`):** تبديل لحظي للغة واتجاه الصفحة (`RTL ↔ LTR`) من شاشة الدخول أو الشريط العلوي، مع حفظ التفضيل وتصدير تقارير `CSV` بكلتا اللغتين.
- **حماية الأدمن الوحيد وإدارة الجلسات:** `scrypt` + Salt عشوائي، `HttpOnly; SameSite=Strict`، `CSP` + فحص `Origin`، قفل تلقائي، حماية من التخمين، قائمة **الجلسات النشطة مع زر طرد باقي الجلسات**.
- **إدارة الأجهزة المتقدمة:**
  - عرض الأجهزة، البحث والتصفية، الفصل المؤقت (`15m / 1h`)، الحظر، أو الموافقة على الأجهزة الجديدة (`Quarantine / Whitelist`).
  - **إضافة / حجز جهاز يدوياً (`MAC / IP`)** وحذف السجلات القديمة (مع حماية جهاز الأدمن من الفصل أو الحذف).
  - **Wake-on-LAN (`WoL`)** لتشغيل أجهزة الكمبيوتر السلكية عن بُعد، وزر نسخ `MAC`، وسجل أحداث خاص بكل جهاز.
  - **تطبيق سياسة سرعة وسعة جماعية** على مجموعة كاملة (`Kids` / `Guests` / `Family` / `Gaming` / `IoT`) بضغطة واحدة.
- **مراقبة السرعة والباقة والرسوم البيانية:** رسم بياني لحظي للتحميل والرفع، فحص السرعة، تتبع الباقة الشهرية وتوقعات النفاد، **رسم بياني للاستهلاك اليومي (آخر 13–14 يوماً)** مخزّن في SQLite، وزر **نسخ ملخص الحالة**.
- **DNS الآمن وبطاقة واي فاي الضيوف:** ملفات جاهزة (`ISP` / `Cloudflare Fast` / `AdGuard Ad-Block` / `Cloudflare Family Safe` / `Custom`) + بطاقة ضيوف (`SSID` / كلمة مرور قابلة للإظهار والنسخ).
- **أداة تشخيص الشبكة (`Ping / DNS Diagnostics`):** فحص زمن الاستجابة للبوابة (`Gateway`) و`1.1.1.1` و`8.8.8.8` لمعرفة هل البطء من الراوتر أم من مزود الخدمة.
- **نسخ احتياطي واستعادة كاملة (`JSON Backup / Restore`)** وتصدير تقارير `CSV`.

---

## التشغيل المحلي | Quick Start

```bash
cd netguard
python3 server.py
```
ثم افتح المتصفح على: `http://127.0.0.1:8787`

للوصول من هاتفك على نفس شبكة الواي فاي المنزلية:
```bash
python3 server.py --host 0.0.0.0 --port 8787
```

لتمرير بيانات دخول الراوتر بأمان عبر متغيرات البيئة:
```bash
export NETGUARD_ROUTER_USER="admin"
export NETGUARD_ROUTER_PASS="your-router-password"
python3 server.py
```

## ملفات المشروع | Files
- `server.py` — الخادم الخلفي، `SQLite`، الأمان، `Wake-on-LAN`، تشخيص الشبكة، `REST API`.
- `adapters.py` — محوّلات الراوترات (`demo`، `lan_scan`، `openwrt`، `mikrotik`، قوالب `WE/Huawei` و`ZTE` و`TP-Link`).
- `web/` — واجهة الويب العربية/الإنجليزية (`index.html`, `styles.css`, `app.js`).
