# NetGuard Admin — حارس الشبكة

تطبيق ثنائي اللغة (**عربي `RTL` ↔ إنجليزي `LTR`**) لإدارة ومراقبة راوتر المنزل بحساب **أدمن واحد ورئيسي فقط**.

A bilingual (**Arabic RTL ↔ English LTR**), sole-admin home router monitor & control console.

## هيكل المستودع | Repository Structure
- **`android/`** — تطبيق أندرويد الأصلي (`com.netguard.admin`, `minSdk 24`, `targetSdk 35`) مع اكتشاف تلقائي لأي راوتر متصل (`Gateway IP` / `SSID` / `Signal`)، فحص الأجهزة على الشبكة المحلية (`LAN Scanner`)، قياس سرعة وتأخير حقيقي (`Ping / DNS`)، `Wake-on-LAN`، تشفير كلمة مرور الأدمن بـ `PBKDF2-HMAC-SHA256`، ومتصفح مدمج لفتح صفحة إدارة الراوتر الرسمية (`RouterWebActivity`).
  - لإعادة البناء: `cd android && chmod +x build.sh && ./build.sh`
- **`server/`** — خادم محلي اختياري بـ Python 3 (بدون أي مكتبات خارجية) + قاعدة بيانات `SQLite` + لوحة ويب تعمل Offline لتشغيل المراقبة التلقائية والجدولة والباقة الشهرية (`scrypt` + `HttpOnly Cookie` + `CSP` + محوّلات `OpenWrt` / `MikroTik REST v7` / `LAN ARP` / `Demo`).
  - للتشغيل: `cd server && python3 server.py`
- **`preview/netguard_dashboard.html`** — معاينة تفاعلية مستقلة بالمتصفح (وضع المحاكاة Demo، كلمة المرور التجريبية `admin1234`).

## ملاحظة أمنية وتقنية | Security & Technical Note
- لا يتم رفع أي مفاتيح توقيع (`*.jks`) أو قواعد بيانات (`*.db`) أو كلمات مرور داخل هذا المستودع.
- غيّر كلمة مرور التوقيع المحلي داخل `android/build.sh` قبل أي نشر عام، ومرّر بيانات دخول الراوتر لخادم Python عبر `NETGUARD_ROUTER_USER` و`NETGUARD_ROUTER_PASS`.
- بدون روت أو كلمة مرور الراوتر، لا يمكن لأي تطبيق أندرويد فصل أجهزة الآخرين أو قياس جيجابايتهم مباشرةً؛ يتم التحكم الفعلي عبر صفحة إدارة الراوتر المدمجة أو عبر API راوتر `MikroTik / OpenWrt` أو خادم `server/server.py`.
