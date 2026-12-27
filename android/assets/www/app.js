(() => {
  const N = window.NetGuardNative || null;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const I18N = {
    ar: {
      brand: 'حارس الشبكة', brandSub: 'v2.0.1 • تحكم مباشر بالراوتر', langBtn: 'EN',
      setupTitle: 'إعداد كلمة سر التطبيق', loginTitle: 'فتح تطبيق NetGuard',
      setupSub: 'أنشئ كلمة مرور لفتح التطبيق على هاتفك فقط (مشفّرة بـ PBKDF2-SHA256). دي غير باسورد الراوتر.',
      loginSub: 'التطبيق محمي بكلمة مرورك فقط مع قفل تلقائي بعد 5 محاولات خاطئة.',
      passPh: 'كلمة المرور (6 أحرف فأكثر)', pass2Ph: 'تأكيد كلمة المرور',
      setupBtn: 'إنشاء ودخول', loginBtn: 'فتح التطبيق',
      pwMismatch: 'كلمتا المرور غير متطابقتين.', wrongPw: 'كلمة المرور غير صحيحة.',
      lockedOut: (s) => `تم القفل مؤقتاً (${s} ثانية).`,
      nav: { home: 'الشبكة', devices: 'الأجهزة', speed: 'السرعة', router: 'الراوتر', security: 'الأمان' },
      connectedWifi: 'متصل بالواي فاي', notOnWifi: 'غير متصل بواي فاي',
      grantLoc: 'اسمح بصلاحية الموقع لإظهار اسم الشبكة (SSID)',
      grantBtn: 'سماح الآن', refresh: 'تحديث',
      gateway: 'عنوان الراوتر', phoneIp: 'IP هاتفك', linkSpd: 'سرعة الربط', signal: 'الإشارة',
      directReady: 'الراوتر مربوط — تحكم مباشر فعّال',
      directNotSet: 'اربط راوترك من تبويب "الراوتر" لتفعيل الفصل بضغطة زر',
      setupRouterBtn: 'ربط الراوتر المباشر (فصل بضغطة زر)',
      openAdminNow: 'فتح صفحة تسجيل دخول الراوتر',
      routerPwHint: 'لراوترك الحالي (WE ZTE H188A): أدخل يوزر وباسورد ضهر الراوتر مرة واحدة في تبويب "الراوتر" لتفصل الأجهزة بضغطة زر.',
      syncBtn: 'مزامنة من الراوتر', syncing: 'جارٍ المزامنة...',
      scanNow: 'فحص محلي (LAN)', scanning: 'جارٍ الفحص...',
      discovered: 'الأجهزة', noDevices: 'اضغط "مزامنة من الراوتر" لعرض الأجهزة الحقيقية مع الـ MAC وزر الفصل، أو "فحص محلي".',
      srcRouter: 'المصدر: بيانات الراوتر المباشرة',
      srcLan: 'المصدر: فحص محلي (LAN) — لم يرجع الراوتر أجهزة بعد',
      sessionTip: 'تلميح: SessionTimeout يعني أن جلسة الراوتر منتهية أو مفتوحة في متصفح آخر — اقفل صفحة الراوتر أو اضغط "فحص توافق الراوتر" في تبويب الراوتر.',
      block: 'فصل', unblock: 'تشغيل', blocking: '...', yourPhone: 'هاتفك',
      blockedBadge: 'محظور', onlineBadge: 'متصل',
      zTeSpeedNote: 'سوفتوير WE ZTE H188A لا يدعم تحديد السرعة لكل جهاز عبر API؛ الفصل والتشغيل وإعادة التشغيل يعملون مباشرة.',
      applySpeed: 'تطبيق السرعة على الراوتر',
      arpNote: 'ملاحظة: الفحص المحلي بدون ربط الراوتر لا يظهر الـ MAC في أندرويد 10+. اربط راوترك من تبويب "الراوتر" لجلب كل الأسماء والـ MAC.',
      runSpeed: 'فحص السرعة الحقيقي', testing: 'جارٍ القياس...',
      runDiag: 'تشخيص Ping / DNS', dlSpeed: 'التحميل', ping: 'البنج',
      speedHistory: 'سجل فحوصات السرعة',
      directTitle: 'ربط الراوتر المباشر (يدعم تغيير الراوتر)',
      directDesc: 'احفظ بيانات دخول كل راوتر بشكل منفصل ومشفّر بـ Android Keystore. لو غيّرت الراوتر لاحقاً اختر النوع الجديد أو اضغط "اكتشاف تلقائي".',
      autoDetect: 'اكتشاف نوع الراوتر', detecting: 'جارٍ الاكتشاف...',
      profileKey: 'ملف الشبكة الحالية',
      driverLabel: 'نوع الراوتر (Driver)',
      drivers: {
        zte_h188a: 'ZTE ZXHN H188A / H168N / H288A (WE)',
        mikrotik: 'MikroTik RouterOS v7 (REST API)',
        openwrt: 'OpenWrt (ubus JSON-RPC)',
        universal_web: 'أي راوتر آخر (متصفح مدمج)'
      },
      routerUrl: 'رابط الراوتر', routerUser: 'اسم المستخدم (عادةً admin)', routerPass: 'كلمة سر ضهر الراوتر',
      routerPassSaved: 'محفوظة ومشفرة (اتركها فارغة للإبقاء عليها)',
      trustCert: 'الوثوق بشهادة HTTPS المحلية للراوتر (داخل 192.168.x.x فقط)',
      saveAndSync: 'حفظ ومزامنة الأجهزة', rebootRouter: 'إعادة تشغيل الراوتر', clearProfile: 'مسح البيانات المحفوظة',
      diagRouterBtn: 'فحص توافق الراوتر (Diagnostics)', diagRunning: 'جارٍ الفحص...', diagCopy: 'نسخ التقرير',
      diagNote: 'التقرير لا يحتوي على كلمة السر أو التوكن — فقط حالة كل صفحة وإصدار الراوتر.',
      confirmReboot: 'إعادة تشغيل الراوتر الآن؟ هيفصل النت دقيقة تقريباً.',
      confirmClear: 'مسح بيانات دخول هذا الراوتر من الهاتف؟',
      browserFallback: 'متصفح صفحة الراوتر الأصلية (بديل شامل)',
      open: 'فتح', commonGws: 'عناوين الراوترات الشائعة',
      guideTitle: 'دليل سريع لأي راوتر آخر',
      guideItems: [
        'ZTE H188A / H168N: يدعم الربط المباشر (فصل/تشغيل + جلب الأجهزة + إعادة تشغيل).',
        'MikroTik RouterOS v7: يدعم الأجهزة + الفصل + تحديد السرعة + إعادة التشغيل.',
        'WE Huawei / TP-Link / Tenda: افتح صفحتها من المتصفح المدمج بالأسفل.'
      ],
      updTitle: 'تحديثات التطبيق', updCur: 'الإصدار المثبّت', updCheck: 'فحص التحديثات',
      updChecking: 'جارٍ الفحص...', updDownload: 'تحميل وتثبيت التحديث', updDownloading: 'جارٍ التحميل...',
      updOpenRel: 'فتح صفحة الإصدارات (GitHub)',
      updBanner: (t) => `يتوفر تحديث جديد (${t})`, updNow: 'تحديث الآن', updLater: 'لاحقاً',
      updNote: 'التطبيق بيفحص GitHub تلقائياً أول ما تفتحه، ولو فيه تحديث جديد بيظهرلك زرار "تحديث الآن" يحمّله ويتحقق من SHA-256 ويفتح شاشة أندرويد للتثبيت بضغطة واحدة (أندرويد لا يسمح بالتثبيت الصامت بدون Play Store أو Root).',
      updTokLabel: 'GitHub Read-Only Token (اختياري لو نسخة المستودع خاصة)',
      updTokPh: 'github_pat_... (يُحفظ مشفّراً)', updTokSaved: 'التوكن محفوظ ومشفّر',
      updTokSave: 'حفظ التوكن', updTokClear: 'مسح التوكن',
      quotaPlan: 'خطة الباقة الشهرية', pkgGb: 'حجم الباقة (GB)', usedGb: 'المستهلك (GB)',
      savePlan: 'حفظ الخطة', daysLeft: 'الأيام المتبقية', renewalDay: 'يوم التجديد (1-31)',
      remainingGb: 'المتبقي', dailyAllow: 'المسموح يومياً', daysShort: 'أيام', perDay: 'GB/يوم',
      changePw: 'تغيير كلمة مرور التطبيق', curPw: 'الحالية', newPw: 'الجديدة', savePw: 'تحديث',
      exportShare: 'مشاركة تقرير الأجهزة (CSV)', lockApp: 'قفل التطبيق الآن',
      themeToggle: 'تبديل الوضع (داكن/فاتح)',
      hints: { router: 'الراوتر', this_phone: 'هاتفك', camera: 'كاميرا', printer: 'طابعة', pc: 'كمبيوتر', web: 'جهاز شبكة', device: 'جهاز' },
      editDev: 'تفاصيل الجهاز', customName: 'الاسم المخصص', group: 'المجموعة', macAddr: 'عنوان MAC',
      speedGoal: 'حد التحميل (Mbps)', ulGoal: 'حد الرفع (Mbps)', quotaGoal: 'السعة المخططة (GB)', notes: 'ملاحظات',
      save: 'حفظ', close: 'إغلاق', wol: 'تشغيل عن بُعد (WoL)', copyIp: 'نسخ IP', copyMac: 'نسخ MAC',
      groups: { admin: 'الأدمن', family: 'العائلة', kids: 'الأطفال', guest: 'الضيوف', iot: 'أجهزة ذكية' },
      saved: 'تم الحفظ.', copied: 'تم النسخ.', wolSent: 'تم إرسال حزمة Wake-on-LAN.',
      wolErr: 'أدخل عنوان MAC صحيح أولاً (AA:BB:CC:DD:EE:FF).',
      speedFail: 'تعذّر القياس المباشر — تأكد من الاتصال بالإنترنت.'
    },
    en: {
      brand: 'NetGuard', brandSub: 'v2.0.1 • Direct Router Control', langBtn: 'عربي',
      setupTitle: 'Set App Lock Password', loginTitle: 'Unlock NetGuard',
      setupSub: 'Create a password to lock this app on your phone (PBKDF2-SHA256). Separate from your router password.',
      loginSub: 'Protected with your password only and temporary lockout after 5 failed tries.',
      passPh: 'Password (min 6 chars)', pass2Ph: 'Confirm password',
      setupBtn: 'Create & Enter', loginBtn: 'Unlock App',
      pwMismatch: 'Passwords do not match.', wrongPw: 'Incorrect password.',
      lockedOut: (s) => `Temporarily locked (${s}s).`,
      nav: { home: 'Network', devices: 'Devices', speed: 'Speed', router: 'Router', security: 'Security' },
      connectedWifi: 'Wi-Fi Connected', notOnWifi: 'No Wi-Fi Connection',
      grantLoc: 'Allow Location permission to display the Wi-Fi name (SSID)',
      grantBtn: 'Allow', refresh: 'Refresh',
      gateway: 'Router Gateway', phoneIp: 'Phone IP', linkSpd: 'Link Speed', signal: 'Signal',
      directReady: 'Router linked — one-tap control active',
      directNotSet: 'Link your router in the "Router" tab for one-tap blocking',
      setupRouterBtn: 'Link Router Directly (One-Tap Block)',
      openAdminNow: 'Open Router Login Page',
      routerPwHint: 'For your ZTE H188A (WE): enter the router sticker login once in the "Router" tab to block/unblock directly.',
      syncBtn: 'Sync from Router', syncing: 'Syncing...',
      scanNow: 'Local Scan (LAN)', scanning: 'Scanning...',
      discovered: 'Devices', noDevices: 'Tap "Sync from Router" for real hostnames, MACs & Block buttons, or "Local Scan".',
      srcRouter: 'Source: Direct Router API',
      srcLan: 'Source: Local LAN Scan — no devices returned by router yet',
      sessionTip: 'Tip: SessionTimeout means the router session expired or is open in another browser — close any router web tab or run Router Diagnostics.',
      block: 'Block', unblock: 'Unblock', blocking: '...', yourPhone: 'Your Phone',
      blockedBadge: 'Blocked', onlineBadge: 'Online',
      zTeSpeedNote: 'Stock WE ZTE H188A firmware does not expose a per-device bandwidth API; Block/Unblock and Reboot work directly.',
      applySpeed: 'Apply Speed Limit on Router',
      arpNote: 'Note: Local scan without router login cannot see MACs on Android 10+. Link your router in the "Router" tab for full MACs & names.',
      runSpeed: 'Run Real Speed Test', testing: 'Measuring...',
      runDiag: 'Ping / DNS Diagnostics', dlSpeed: 'Download', ping: 'Ping',
      speedHistory: 'Speed Test History',
      directTitle: 'Direct Router Link (Multi-Router Ready)',
      directDesc: 'Each router profile is saved separately and encrypted with Android Keystore. If you change routers later, pick a new driver or tap Auto-Detect.',
      autoDetect: 'Auto-Detect Router', detecting: 'Detecting...',
      profileKey: 'Current network profile',
      driverLabel: 'Router Driver',
      drivers: {
        zte_h188a: 'ZTE ZXHN H188A / H168N / H288A (WE)',
        mikrotik: 'MikroTik RouterOS v7 (REST API)',
        openwrt: 'OpenWrt (ubus JSON-RPC)',
        universal_web: 'Any Other Router (Embedded Browser)'
      },
      routerUrl: 'Router URL', routerUser: 'Username (usually admin)', routerPass: 'Router Admin Password',
      routerPassSaved: 'Saved & encrypted (leave blank to keep)',
      trustCert: 'Trust router local HTTPS cert (private 192.168.x.x LAN only)',
      saveAndSync: 'Save & Sync Devices', rebootRouter: 'Reboot Router', clearProfile: 'Clear Saved Profile',
      diagRouterBtn: 'Run Router Diagnostics', diagRunning: 'Checking...', diagCopy: 'Copy Report',
      diagNote: 'Redacted report: contains NO password, cookie values, or tokens — only endpoint status and field names.',
      confirmReboot: 'Reboot router now? Internet will drop for ~1–2 minutes.',
      confirmClear: 'Clear saved credentials for this router?',
      browserFallback: 'Universal Router Login Browser (Fallback)',
      open: 'Open', commonGws: 'Common Router Gateways',
      guideTitle: 'Quick Guide for Other Routers',
      guideItems: [
        'ZTE H188A / H168N: Direct sync, one-tap Block/Unblock & Reboot.',
        'MikroTik RouterOS v7: Direct sync, Block/Unblock, Speed Limit & Reboot.',
        'WE Huawei / TP-Link / Tenda: Use the embedded browser below.'
      ],
      updTitle: 'App Updates', updCur: 'Installed Version', updCheck: 'Check for Updates',
      updChecking: 'Checking...', updDownload: 'Download & Install Update', updDownloading: 'Downloading...',
      updOpenRel: 'Open GitHub Releases',
      updBanner: (t) => `New update available (${t})`, updNow: 'Update Now', updLater: 'Later',
      updNote: 'The app checks GitHub automatically on unlock. When a new version exists, tap Update Now to download, verify SHA-256, and open Android\'s one-tap installer (silent installs require Play Store or root).',
      updTokLabel: 'GitHub Read-Only Token (optional for private forks)',
      updTokPh: 'github_pat_... (stored encrypted)', updTokSaved: 'Token saved & encrypted',
      updTokSave: 'Save Token', updTokClear: 'Clear Token',
      quotaPlan: 'Monthly Plan Tracker', pkgGb: 'Plan Size (GB)', usedGb: 'Used (GB)',
      savePlan: 'Save Plan', daysLeft: 'Days Left', renewalDay: 'Renewal Day (1-31)',
      remainingGb: 'Remaining', dailyAllow: 'Allowed / day', daysShort: 'days', perDay: 'GB/day',
      changePw: 'Change App Lock Password', curPw: 'Current', newPw: 'New', savePw: 'Update',
      exportShare: 'Share Devices Report (CSV)', lockApp: 'Lock App Now',
      themeToggle: 'Toggle Theme (Dark/Light)',
      hints: { router: 'Router', this_phone: 'This Phone', camera: 'Camera', printer: 'Printer', pc: 'PC', web: 'Web Device', device: 'Device' },
      editDev: 'Device Details', customName: 'Custom Name', group: 'Group', macAddr: 'MAC Address',
      speedGoal: 'Download Limit (Mbps)', ulGoal: 'Upload Limit (Mbps)', quotaGoal: 'Planned Quota (GB)', notes: 'Notes',
      save: 'Save', close: 'Close', wol: 'Wake-on-LAN', copyIp: 'Copy IP', copyMac: 'Copy MAC',
      groups: { admin: 'Admin', family: 'Family', kids: 'Kids', guest: 'Guest', iot: 'IoT' },
      saved: 'Saved.', copied: 'Copied.', wolSent: 'Wake-on-LAN magic packet sent.',
      wolErr: 'Enter a valid MAC first (AA:BB:CC:DD:EE:FF).',
      speedFail: 'Measurement failed — check your internet connection.'
    }
  };

  function calcDaysUntilRenewal(renewalDay) {
    const day = Number(renewalDay);
    if (!Number.isFinite(day) || day < 1 || day > 31) return null;
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const lastDayThisMonth = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
    let target = new Date(now.getFullYear(), now.getMonth(), Math.min(day, lastDayThisMonth));
    if (target <= today) {
      const lastDayNext = new Date(now.getFullYear(), now.getMonth() + 2, 0).getDate();
      target = new Date(now.getFullYear(), now.getMonth() + 1, Math.min(day, lastDayNext));
    }
    return Math.max(0, Math.round((target.getTime() - today.getTime()) / 86400000));
  }

  function defaultData() {
    const autoDays = calcDaysUntilRenewal(1);
    return {
      lang: 'ar', theme: 'dark',
      pkgGb: 200, usedGb: 0, daysLeft: autoDays !== null ? autoDays : 30, renewalDay: '',
      savedDevices: {}, // key (mac or ip) -> { name, group, mac, speedGoal, ulGoal, quotaGoal, notes }
      lastScan: [],
      routerDevices: [],
      speedHistory: []
    };
  }

  let data = defaultData();
  try {
    const raw = N ? N.loadStateJson() : localStorage.getItem('ng_apk_state');
    if (raw) data = Object.assign(defaultData(), JSON.parse(raw));
  } catch (e) {}

  function save() {
    const s = JSON.stringify(data);
    try { if (N) N.saveStateJson(s); else localStorage.setItem('ng_apk_state', s); } catch (e) {}
  }

  const T = () => I18N[data.lang] || I18N.ar;
  function syncDir() {
    document.documentElement.lang = data.lang;
    document.documentElement.dir = data.lang === 'ar' ? 'rtl' : 'ltr';
    document.documentElement.setAttribute('data-theme', data.theme);
  }
  syncDir();

  let unlocked = false;
  let auth = N ? JSON.parse(N.getAuthStatus()) : { configured: !!localStorage.getItem('ng_apk_pw'), lockSecondsLeft: 0 };
  let tab = 'home';
  let wifi = { connected: false, ssid: '', gatewayIp: '192.168.1.1', phoneIp: '', band: '', linkSpeedMbps: 0, rssiDbm: 0, locationGranted: true };
  let profile = { gatewayKey: '192.168.1.1', driverId: 'zte_h188a', baseUrl: 'https://192.168.1.1', username: 'admin', hasPassword: false, trustLocalCert: true, supportsBlock: true, supportsSpeedLimit: false, supportsReboot: true };
  let scanning = false, scanProgress = 0, scanFound = 0, arpVisible = true;
  let syncingRouter = false, detecting = false, routerStatusMsg = '', routerStatusOk = true;
  let diagnosingRouter = false, routerDiagText = '';
  let updInfo = { versionName: '2.0.1', versionCode: 7, repo: 'ahmednasser96ai/netguard-admin', releasesPage: 'https://github.com/ahmednasser96ai/netguard-admin/releases', hasToken: false, canInstall: false };
  let updChecking = false, updDownloading = false, updPercent = 0, updResult = null, updMsg = '', updOk = true;
  let updAutoChecked = false, updBannerDismissed = false;
  let busyMac = '';
  let diag = null, testingSpeed = false, selectedKey = null;

  function refreshWifi() {
    if (N) {
      try { wifi = JSON.parse(N.getWifiInfo()); } catch (e) {}
      try {
        profile = JSON.parse(N.getRouterProfile());
        const gwIp = profile.gatewayIp || wifi.gatewayIp || '192.168.1.1';
        if (!profile.baseUrl || profile.baseUrl === 'https://' || (profile.gatewayKey && profile.gatewayKey !== gwIp && profile.baseUrl.includes(profile.gatewayKey))) {
          profile.baseUrl = 'https://' + gwIp;
        }
      } catch (e) {}
      try { if (N.getUpdateInfo) updInfo = JSON.parse(N.getUpdateInfo()); } catch (e) {}
    } else {
      wifi = { connected: true, ssid: 'Home-WiFi-Demo', gatewayIp: '192.168.1.1', phoneIp: '192.168.1.3', band: '2.4 GHz', linkSpeedMbps: 130, rssiDbm: -39, locationGranted: true };
    }
  }
  refreshWifi();

  function autoCheckUpdateOnce() {
    if (updAutoChecked || !N || !N.checkForUpdate) return;
    updAutoChecked = true;
    try { N.checkForUpdate('__onAutoUpdateCheck'); } catch (e) {}
  }

  function toast(msg) {
    const root = document.getElementById('toast-root');
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    root.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  window.__onPermissionResult = () => { refreshWifi(); render(); };
  window.__handleBack = () => {
    if (selectedKey) { selectedKey = null; render(); return true; }
    if (tab !== 'home') { tab = 'home'; render(); return true; }
    return false;
  };
  window.__onDetectResult = (res) => {
    detecting = false;
    routerStatusOk = !!res.ok;
    routerStatusMsg = res.message || '';
    if (res.driverId && res.driverId !== 'universal_web') {
      profile.driverId = res.driverId;
      profile.baseUrl = (res.driverId === 'openwrt' ? 'http://' : 'https://') + (wifi.gatewayIp || '192.168.1.1');
    }
    toast(res.message || (res.ok ? 'Detected' : 'Not detected'));
    render();
  };
  window.__onRouterSync = (res) => {
    syncingRouter = false;
    routerStatusOk = !!res.ok;
    routerStatusMsg = res.message || '';
    if (res.ok) {
      data.routerDevices = res.devices || [];
      save();
      toast(res.message || 'Synced!');
    } else {
      toast(res.message || 'Sync failed');
    }
    render();
  };
  window.__onRouterDiag = (res) => {
    diagnosingRouter = false;
    routerStatusOk = !!res.ok;
    routerDiagText = res.modelHint || res.message || '';
    toast(res.message || (res.ok ? 'Diagnostics ready' : 'Diagnostics failed'));
    render();
  };
  window.__onUpdateCheck = (res) => {
    updChecking = false;
    updResult = res;
    updOk = !!res.ok;
    updMsg = res.message || '';
    if (res && res.ok && res.updateAvailable) updBannerDismissed = false;
    toast(updMsg || (res.ok ? 'Checked' : 'Failed'));
    render();
  };
  window.__onAutoUpdateCheck = (res) => {
    if (res && res.ok && res.updateAvailable && res.downloadUrl) {
      updResult = res;
      updOk = true;
      updMsg = res.message || '';
      updBannerDismissed = false;
      toast(T().updBanner(res.latestTag || 'new'));
      render();
    }
  };
  window.__onUpdateDownload = (res) => {
    if (!res.done) {
      updDownloading = true;
      updPercent = res.percent || 0;
      const bar = document.getElementById('upd-prog-bar');
      const txt = document.getElementById('upd-prog-txt');
      if (bar) bar.style.width = updPercent + '%';
      if (txt) txt.textContent = updPercent + '%';
    } else {
      updDownloading = false;
      updOk = !!res.ok;
      updMsg = res.message || '';
      toast(updMsg || (res.ok ? 'Installer opened' : 'Download failed'));
      render();
    }
  };
  window.__onBlockResult = (res) => {
    busyMac = '';
    const msg = res.message || (res.ok ? 'Done' : 'Failed');
    routerStatusOk = !!res.ok;
    if (!res.ok) routerStatusMsg = msg;
    toast(msg);
    if (res.ok && N) {
      syncingRouter = true;
      N.routerSyncDevices('__onRouterSync');
    }
    render();
  };
  window.__onSpeedLimitResult = (res) => {
    toast(res.message || (res.ok ? 'Applied' : 'Failed'));
  };
  window.__onRebootResult = (res) => {
    toast(res.message || (res.ok ? 'Rebooting...' : 'Failed'));
  };
  window.__onScanUpdate = (res) => {
    if (!res.done) {
      scanning = true; scanProgress = res.progress || 0; scanFound = res.foundCount || 0;
      const pEl = document.getElementById('scan-prog-bar');
      const tEl = document.getElementById('scan-prog-txt');
      if (pEl) pEl.style.width = scanProgress + '%';
      if (tEl) tEl.textContent = `${scanProgress}% • ${scanFound}`;
    } else {
      scanning = false; scanProgress = 100; arpVisible = res.arpVisible !== false;
      data.lastScan = res.devices || [];
      save(); render();
    }
  };
  window.__onDiagResult = (res) => { diag = res.checks || []; render(); };
  window.__onSpeedResult = (res) => {
    testingSpeed = false;
    if (res.ok) {
      const now = new Date();
      data.speedHistory.unshift({ time: `${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}`, down: res.downMbps, ping: res.pingMs });
      data.speedHistory = data.speedHistory.slice(0, 12);
      save(); toast(`${res.downMbps} Mbps • ${res.pingMs} ms`);
    } else {
      toast(T().speedFail);
    }
    render();
  };

  function syncFromRouter() {
    if (syncingRouter) return;
    syncingRouter = true; render();
    if (N) N.routerSyncDevices('__onRouterSync');
    else setTimeout(() => window.__onRouterSync({ ok: true, message: 'Demo sync (2 devices)', devices: [
      { name: 'Admin-Phone', ip: '192.168.1.3', mac: 'A4:83:E7:00:00:03', band: '2.4 GHz', blocked: false, active: true },
      { name: 'LivingRoom-TV', ip: '192.168.1.2', mac: 'BC:14:85:00:00:02', band: 'LAN', blocked: false, active: true }
    ] }), 500);
  }

  function startScan() {
    if (scanning) return;
    scanning = true; scanProgress = 5; scanFound = 0; render();
    if (N) N.scanLan('__onScanUpdate');
  }

  function drawSpeedChart() {
    const c = document.getElementById('sp-canvas');
    if (!c || !data.speedHistory.length) return;
    const rect = c.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(240, Math.floor(rect.width)), h = Math.max(120, Math.floor(rect.height));
    c.width = w * dpr; c.height = h * dpr;
    const ctx = c.getContext('2d'); ctx.scale(dpr, dpr);
    const pts = [...data.speedHistory].reverse();
    const maxV = Math.max(10, ...pts.map(p => p.down)) * 1.15;
    const barCol = getComputedStyle(document.documentElement).getPropertyValue('--bar').trim() || '#38bdf8';
    const muted = getComputedStyle(document.documentElement).getPropertyValue('--muted').trim() || '#93a4b5';
    const padL = 32, padB = 20, padT = 10, padR = 10, cw = w - padL - padR, ch = h - padT - padB;
    ctx.font = '11px system-ui, sans-serif'; ctx.fillStyle = muted;
    ctx.fillText(Math.round(maxV) + 'M', 2, 16); ctx.fillText('0', 8, h - padB);
    const slot = cw / pts.length, bw = Math.max(10, Math.min(34, slot * 0.6));
    pts.forEach((p, i) => {
      const bh = Math.max(4, (p.down / maxV) * ch);
      const x = padL + i * slot + (slot - bw) / 2, y = padT + ch - bh;
      ctx.fillStyle = barCol; ctx.fillRect(x, y, bw, bh);
      ctx.fillStyle = muted; ctx.textAlign = 'center'; ctx.fillText(p.time, x + bw / 2, h - 5);
    });
  }

  function renderAuth() {
    const tr = T(), isSetup = !auth.configured;
    return `
      <div class="auth-wrap">
        <div class="card" style="width:100%; max-width:390px;">
          <div class="row between">
            <div><h1 style="margin:0; font-size:20px;">${tr.brand}</h1><div class="muted">${isSetup ? tr.setupTitle : tr.loginTitle}</div></div>
            <button id="a-lang" class="btn btn-ghost btn-sm">${tr.langBtn}</button>
          </div>
          <div class="subtle muted">${isSetup ? tr.setupSub : tr.loginSub}</div>
          <form id="a-form" style="display:flex; flex-direction:column; gap:10px;">
            <input id="a-pw" type="password" class="input" placeholder="${tr.passPh}" required minlength="${isSetup ? 6 : 1}" />
            ${isSetup ? `<input id="a-pw2" type="password" class="input" placeholder="${tr.pass2Ph}" required minlength="6" />` : ''}
            <div id="a-err" class="hidden" style="color:var(--err); font-size:12px; font-weight:600;"></div>
            <button type="submit" class="btn btn-primary btn-full">${isSetup ? tr.setupBtn : tr.loginBtn}</button>
          </form>
        </div>
      </div>
    `;
  }

  function renderHome() {
    const tr = T();
    const pkg = Math.max(1, Number(data.pkgGb || 200));
    const used = Math.max(0, Number(data.usedGb || 0));
    const pct = Math.min(100, Math.round((used / pkg) * 100));
    const remaining = Math.max(0, pkg - used);
    const autoFromRenewal = data.renewalDay ? calcDaysUntilRenewal(data.renewalDay) : null;
    const daysLeft = autoFromRenewal !== null ? autoFromRenewal : Math.max(0, Number(data.daysLeft ?? 0));
    const dailyAllow = daysLeft > 0 ? (remaining / daysLeft) : remaining;
    const linked = profile.hasPassword && profile.driverId !== 'universal_web';

    return `
      <div class="card">
        <div class="row between">
          <div class="row">
            <span class="badge ${wifi.connected ? 'b-ok' : 'b-err'}">${wifi.connected ? tr.connectedWifi : tr.notOnWifi}</span>
            ${wifi.band ? `<span class="badge b-info ltr">${esc(wifi.band)}</span>` : ''}
          </div>
          <button id="btn-ref-wifi" class="btn btn-ghost btn-sm">${tr.refresh}</button>
        </div>
        <div style="font-size:18px; font-weight:800;" class="ltr">${esc(wifi.ssid || (wifi.connected ? 'Wi-Fi' : '—'))}</div>
        <div class="badge ${linked ? 'b-ok' : 'b-warn'}" style="width:fit-content;">${linked ? `${tr.directReady} (${esc(profile.driverId)})` : tr.directNotSet}</div>
        ${!wifi.locationGranted && wifi.connected ? `
          <div class="subtle row between"><span class="muted">${tr.grantLoc}</span><button id="btn-grant" class="btn btn-primary btn-sm">${tr.grantBtn}</button></div>
        ` : ''}
        <div class="grid2">
          <div class="kpi"><div class="muted">${tr.gateway}</div><div class="kpi-val ltr mono">${esc(wifi.gatewayIp)}</div></div>
          <div class="kpi"><div class="muted">${tr.phoneIp}</div><div class="kpi-val ltr mono">${esc(wifi.phoneIp || '—')}</div></div>
          <div class="kpi"><div class="muted">${tr.linkSpd}</div><div class="kpi-val ltr">${wifi.linkSpeedMbps || 0} <small class="muted">Mbps</small></div></div>
          <div class="kpi"><div class="muted">${tr.signal}</div><div class="kpi-val ltr">${wifi.rssiDbm ? `${wifi.rssiDbm} dBm` : '—'}</div></div>
        </div>
        ${linked
          ? `<button id="btn-go-devices-sync" class="btn btn-primary btn-full">${tr.syncBtn}</button>`
          : `<button id="btn-go-router-setup" class="btn btn-primary btn-full">${tr.setupRouterBtn}</button>`}
        <button id="btn-open-gw" class="btn btn-ghost btn-full">${tr.openAdminNow} (<span class="ltr">${esc(wifi.gatewayIp)}</span>)</button>
      </div>

      <div class="card">
        <div class="row between">
          <h2 class="card-title">${tr.quotaPlan}</h2>
          <span class="badge ${pct >= 85 ? 'b-err' : pct >= 65 ? 'b-warn' : 'b-ok'} ltr">${pct}%</span>
        </div>
        <div class="progress"><span style="width:${pct}%; background:${pct >= 85 ? 'var(--err)' : pct >= 65 ? 'var(--warn)' : 'var(--primary)'};"></span></div>
        <div class="muted ltr">${used} / ${pkg} GB • ${daysLeft} ${tr.daysShort}</div>
        <div class="grid2">
          <div class="kpi"><div class="muted">${tr.remainingGb}</div><div class="kpi-val ltr">${remaining.toFixed(1)} <small class="muted">GB</small></div></div>
          <div class="kpi"><div class="muted">${tr.dailyAllow}</div><div class="kpi-val ltr">${dailyAllow.toFixed(1)} <small class="muted">${tr.perDay}</small></div></div>
        </div>
        <div class="grid2">
          <div><label class="label">${tr.pkgGb}</label><input id="q-pkg" type="number" min="1" step="1" class="input ltr" value="${pkg}" /></div>
          <div><label class="label">${tr.usedGb}</label><input id="q-used" type="number" min="0" step="0.1" class="input ltr" value="${used}" /></div>
          <div><label class="label">${tr.daysLeft}</label><input id="q-days" type="number" min="0" max="31" step="1" class="input ltr" value="${daysLeft}" /></div>
          <div><label class="label">${tr.renewalDay}</label><input id="q-renew" type="number" min="1" max="31" step="1" placeholder="1–31" class="input ltr" value="${esc(data.renewalDay || '')}" /></div>
        </div>
        <button id="btn-save-q" class="btn btn-primary btn-sm">${tr.savePlan}</button>
      </div>
    `;
  }

  function renderDevices() {
    const tr = T();
    const linked = profile.hasPassword && profile.driverId !== 'universal_web';
    const routerList = data.routerDevices || [];
    const scanList = data.lastScan || [];
    const usingRouter = routerList.length > 0;
    const list = usingRouter ? routerList : scanList.map(d => ({
      name: d.hostname || (d.isGateway ? tr.hints.router : d.isSelf ? tr.hints.this_phone : `${tr.hints[d.hint] || tr.hints.device} (${d.ip.split('.').pop()})`),
      ip: d.ip, mac: d.mac || '', band: d.isGateway ? 'Gateway' : 'LAN',
      blocked: false, active: true, latencyMs: d.latencyMs, source: 'lan_scan', isSelf: !!d.isSelf, isGateway: !!d.isGateway
    }));
    const hasTimeoutErr = routerStatusMsg && routerStatusMsg.toLowerCase().includes('sessiontimeout');

    return `
      <div class="card">
        <div class="row between">
          <h2 class="card-title">${tr.discovered} (${list.length})</h2>
          <div class="row">
            ${linked ? `<button id="btn-sync-router" class="btn btn-primary btn-sm" ${syncingRouter ? 'disabled' : ''}>${syncingRouter ? tr.syncing : tr.syncBtn}</button>` : ''}
            <button id="btn-scan" class="btn ${linked ? 'btn-ghost' : 'btn-primary'} btn-sm" ${scanning ? 'disabled' : ''}>${scanning ? tr.scanning : tr.scanNow}</button>
          </div>
        </div>
        ${!linked ? `<div class="subtle muted">${tr.routerPwHint}</div>` : ''}
        ${linked && profile.driverId === 'zte_h188a' ? `<div class="subtle muted">${tr.zTeSpeedNote}</div>` : ''}
        ${routerStatusMsg ? `<div class="badge ${routerStatusOk ? 'b-ok' : 'b-err'}" style="white-space:normal;">${esc(routerStatusMsg)}</div>` : ''}
        ${hasTimeoutErr ? `<div class="subtle muted">${tr.sessionTip}</div>` : ''}
        ${list.length ? `<div class="badge ${usingRouter ? 'b-ok' : 'b-warn'}" style="width:fit-content;">${usingRouter ? tr.srcRouter : tr.srcLan}</div>` : ''}
        ${scanning ? `<div class="progress"><span id="scan-prog-bar" style="width:${scanProgress}%;"></span></div><div id="scan-prog-txt" class="muted ltr">${scanProgress}% • ${scanFound}</div>` : ''}
        ${!list.length && !scanning && !syncingRouter ? `<div class="subtle muted">${tr.noDevices}</div>` : ''}

        ${list.map(d => {
          const key = d.mac || d.ip;
          const saved = data.savedDevices[key] || data.savedDevices[d.ip] || {};
          const displayName = saved.name || d.name || d.ip;
          const mac = saved.mac || d.mac || '';
          const isSelf = !!d.isSelf || (!!wifi.phoneIp && d.ip === wifi.phoneIp);
          const isGw = !!d.isGateway || (!!wifi.gatewayIp && d.ip === wifi.gatewayIp);
          const canBlock = profile.supportsBlock && linked && !!mac && !isSelf && !isGw;
          return `
            <div class="dev-item" data-key="${esc(key)}" style="cursor:pointer;">
              <div style="min-width:0; flex:1;">
                <div style="font-weight:700;" class="row">
                  <span>${esc(displayName)}</span>
                  ${isSelf ? `<span class="badge b-ok">${tr.yourPhone}</span>` : ''}
                  ${d.blocked ? `<span class="badge b-err">${tr.blockedBadge}</span>` : ''}
                </div>
                <div class="muted ltr mono">${esc(d.ip || '—')}${mac ? ` • ${esc(mac)}` : ''} • ${esc(d.band || '')}</div>
              </div>
              ${canBlock ? `
                <button class="btn btn-sm ${d.blocked ? 'btn-primary' : 'btn-danger'}" data-toggle-block="${esc(mac)}" data-ip="${esc(d.ip || '')}" data-name="${esc(displayName)}" data-blocked="${d.blocked ? '1' : '0'}" ${busyMac === mac ? 'disabled' : ''}>
                  ${busyMac === mac ? tr.blocking : (d.blocked ? tr.unblock : tr.block)}
                </button>
              ` : `<span class="badge b-muted ltr">${d.latencyMs > 0 ? `${d.latencyMs} ms` : esc(d.band || '')}</span>`}
            </div>
          `;
        }).join('')}
        ${!routerList.length && scanList.length && !arpVisible ? `<div class="subtle muted">${tr.arpNote}</div>` : ''}
      </div>
    `;
  }

  function renderSpeed() {
    const tr = T();
    const latest = data.speedHistory[0];
    return `
      <div class="card">
        <h2 class="card-title">${tr.runSpeed}</h2>
        ${latest ? `
          <div class="grid2">
            <div class="kpi"><div class="muted">${tr.dlSpeed}</div><div class="kpi-val ltr">${latest.down} <small class="muted">Mbps</small></div></div>
            <div class="kpi"><div class="muted">${tr.ping}</div><div class="kpi-val ltr">${latest.ping} <small class="muted">ms</small></div></div>
          </div>
        ` : ''}
        <div class="row">
          <button id="btn-speed" class="btn btn-primary" style="flex:1;" ${testingSpeed ? 'disabled' : ''}>${testingSpeed ? tr.testing : tr.runSpeed}</button>
          <button id="btn-diag" class="btn btn-ghost">${tr.runDiag}</button>
        </div>
        ${diag ? `<div style="display:flex; flex-direction:column; gap:6px;">${diag.map(x => `<div class="subtle row between"><strong class="ltr mono">${esc(x.target)} <small class="muted">(${esc(x.role)})</small></strong><span class="badge ${x.reachable ? 'b-ok' : 'b-err'} ltr">${x.reachable ? `${x.latencyMs} ms` : 'OFF'}</span></div>`).join('')}</div>` : ''}
      </div>
      <div class="card">
        <h2 class="card-title">${tr.speedHistory}</h2>
        <div class="chart-box"><canvas id="sp-canvas"></canvas></div>
        ${data.speedHistory.map(h => `<div class="subtle row between"><span class="ltr muted">${esc(h.time)}</span><strong class="ltr">${h.down} Mbps • ${h.ping} ms</strong></div>`).join('')}
      </div>
    `;
  }

  function renderRouter() {
    const tr = T();
    const gws = ['192.168.1.1', '192.168.0.1', '192.168.100.1', '192.168.8.1', '192.168.88.1'];
    return `
      <div class="card">
        <div class="row between">
          <h2 class="card-title">${tr.directTitle}</h2>
          <button id="btn-detect" class="btn btn-ghost btn-sm" ${detecting ? 'disabled' : ''}>${detecting ? tr.detecting : tr.autoDetect}</button>
        </div>
        <div class="muted">${tr.directDesc}</div>
        <div class="subtle muted">${tr.profileKey}: <strong class="ltr mono">${esc(profile.gatewayKey)}</strong></div>
        ${routerStatusMsg ? `<div class="badge ${routerStatusOk ? 'b-ok' : 'b-err'}" style="white-space:normal;">${esc(routerStatusMsg)}</div>` : ''}

        <div>
          <label class="label">${tr.driverLabel}</label>
          <select id="rp-driver" class="input">
            ${Object.entries(tr.drivers).map(([id, lbl]) => `<option value="${id}" ${profile.driverId === id ? 'selected' : ''}>${lbl}</option>`).join('')}
          </select>
        </div>
        <div><label class="label">${tr.routerUrl}</label><input id="rp-url" class="input ltr mono" value="${esc(profile.baseUrl)}" /></div>
        <div class="grid2">
          <div><label class="label">${tr.routerUser}</label><input id="rp-user" class="input ltr" value="${esc(profile.username)}" /></div>
          <div><label class="label">${tr.routerPass}</label><input id="rp-pass" type="password" class="input" placeholder="${profile.hasPassword ? tr.routerPassSaved : '••••••••'}" /></div>
        </div>
        <label class="row muted" style="font-size:12px;">
          <input id="rp-trust" type="checkbox" ${profile.trustLocalCert ? 'checked' : ''} />
          <span>${tr.trustCert}</span>
        </label>
        <div class="row">
          <button id="btn-save-sync" class="btn btn-primary" style="flex:1;" ${syncingRouter ? 'disabled' : ''}>${syncingRouter ? tr.syncing : tr.saveAndSync}</button>
          ${profile.supportsReboot && profile.hasPassword ? `<button id="btn-reboot-direct" class="btn btn-danger btn-sm">${tr.rebootRouter}</button>` : ''}
        </div>
        ${profile.hasPassword ? `
          <div class="row">
            <button id="btn-diag-router" class="btn btn-ghost btn-sm" style="flex:1;" ${diagnosingRouter ? 'disabled' : ''}>${diagnosingRouter ? tr.diagRunning : tr.diagRouterBtn}</button>
            <button id="btn-clear-prof" class="btn btn-ghost btn-sm">${tr.clearProfile}</button>
          </div>
        ` : ''}
        ${routerDiagText ? `
          <div class="muted">${tr.diagNote}</div>
          <pre class="diag-pre ltr mono">${esc(routerDiagText)}</pre>
          <button id="btn-copy-diag" class="btn btn-ghost btn-sm">${tr.diagCopy}</button>
        ` : ''}
      </div>

      <div class="card">
        <h2 class="card-title">${tr.browserFallback}</h2>
        <button id="btn-open-detected" class="btn btn-ghost btn-full">${tr.openAdminNow} (<span class="ltr">${esc(wifi.gatewayIp)}</span>)</button>
        <div class="row">
          <input id="custom-gw" class="input ltr mono" style="flex:1;" value="https://${esc(wifi.gatewayIp)}" />
          <button id="btn-open-custom" class="btn btn-ghost">${tr.open}</button>
        </div>
        <div class="muted">${tr.commonGws}:</div>
        <div class="row">${gws.map(ip => `<button class="btn btn-ghost btn-sm ltr mono" data-open-ip="${ip}">${ip}</button>`).join('')}</div>
      </div>

      <div class="card">
        <h2 class="card-title">${tr.guideTitle}</h2>
        ${tr.guideItems.map(i => `<div class="subtle muted">${esc(i)}</div>`).join('')}
      </div>
    `;
  }

  function renderSecurity() {
    const tr = T();
    const hasNew = updResult && updResult.ok && updResult.updateAvailable && updResult.downloadUrl;
    return `
      <div class="card">
        <div class="row between">
          <h2 class="card-title">${tr.updTitle}</h2>
          <span class="badge b-info ltr mono">v${esc(updInfo.versionName || '2.0.1')}</span>
        </div>
        <div class="muted">${tr.updNote}</div>
        ${updMsg ? `<div class="badge ${updOk ? 'b-ok' : 'b-warn'}" style="white-space:normal;">${esc(updMsg)}</div>` : ''}
        ${updDownloading ? `<div class="progress"><span id="upd-prog-bar" style="width:${updPercent}%;"></span></div><div id="upd-prog-txt" class="muted ltr">${updPercent}%</div>` : ''}
        ${hasNew ? `
          <button id="btn-upd-install" class="btn btn-primary btn-full" ${updDownloading ? 'disabled' : ''}>${updDownloading ? tr.updDownloading : `${tr.updDownload} (${esc(updResult.latestTag)})`}</button>
          ${updResult.notes ? `<pre class="diag-pre ltr">${esc(updResult.notes)}</pre>` : ''}
        ` : ''}
        <div class="row">
          <button id="btn-upd-check" class="btn ${hasNew ? 'btn-ghost' : 'btn-primary'}" style="flex:1;" ${updChecking || updDownloading ? 'disabled' : ''}>${updChecking ? tr.updChecking : tr.updCheck}</button>
          <button id="btn-upd-releases" class="btn btn-ghost btn-sm">${tr.updOpenRel}</button>
        </div>
        <details class="details-box" ${updResult && updResult.isPrivate ? 'open' : ''}>
          <summary>${tr.updTokLabel}${updInfo.hasToken ? ' ✓' : ''}</summary>
          <div style="display:flex; flex-direction:column; gap:7px; margin-top:6px;">
            <input id="upd-token-inp" type="password" class="input ltr mono" placeholder="${updInfo.hasToken ? tr.updTokSaved : tr.updTokPh}" />
            <div class="row">
              <button id="btn-upd-tok-save" class="btn btn-ghost btn-sm" style="flex:1;">${tr.updTokSave}</button>
              ${updInfo.hasToken ? `<button id="btn-upd-tok-clear" class="btn btn-danger btn-sm">${tr.updTokClear}</button>` : ''}
            </div>
          </div>
        </details>
      </div>

      <div class="card">
        <h2 class="card-title">${tr.changePw}</h2>
        <form id="pw-form" style="display:flex; flex-direction:column; gap:9px;">
          <input id="cur-pw" type="password" class="input" placeholder="${tr.curPw}" required />
          <input id="new-pw" type="password" class="input" placeholder="${tr.newPw}" required minlength="6" />
          <button type="submit" class="btn btn-primary">${tr.savePw}</button>
        </form>
      </div>
      <div class="card">
        <button id="btn-theme" class="btn btn-ghost btn-full">${tr.themeToggle}</button>
        <button id="btn-share-csv" class="btn btn-ghost btn-full">${tr.exportShare}</button>
        <button id="btn-lock" class="btn btn-danger btn-full">${tr.lockApp}</button>
      </div>
    `;
  }

  function renderDeviceSheet() {
    if (!selectedKey) return '';
    const tr = T();
    const routerMatch = (data.routerDevices || []).find(x => (x.mac || x.ip) === selectedKey);
    const scanMatch = (data.lastScan || []).find(x => (x.mac || x.ip) === selectedKey);
    const dev = routerMatch || scanMatch || { ip: selectedKey, mac: '' };
    const saved = data.savedDevices[selectedKey] || {};
    const mac = saved.mac || dev.mac || '';
    const isSelf = !!wifi.phoneIp && dev.ip === wifi.phoneIp;
    const linked = profile.hasPassword && profile.driverId !== 'universal_web';

    return `
      <div class="modal-bg" id="sheet-bg">
        <div class="sheet">
          <div class="row between"><h3 class="card-title">${tr.editDev}</h3><button id="sh-close" class="btn btn-ghost btn-sm">${tr.close}</button></div>
          <div class="subtle ltr mono">${esc(dev.ip || '—')}${mac ? ` • ${esc(mac)}` : ''}</div>
          <div class="row">
            <button id="sh-copy-ip" class="btn btn-ghost btn-sm" data-val="${esc(dev.ip || '')}">${tr.copyIp}</button>
            ${mac ? `<button id="sh-copy-mac" class="btn btn-ghost btn-sm" data-val="${esc(mac)}">${tr.copyMac}</button>` : ''}
            <button id="sh-wol" class="btn btn-ghost btn-sm">${tr.wol}</button>
          </div>
          ${linked && profile.supportsBlock && mac && !isSelf ? `
            <button id="sh-toggle-block" class="btn ${dev.blocked ? 'btn-primary' : 'btn-danger'} btn-full" data-mac="${esc(mac)}" data-ip="${esc(dev.ip || '')}" data-name="${esc(saved.name || dev.name || '')}" data-blocked="${dev.blocked ? '1' : '0'}">
              ${dev.blocked ? tr.unblock : tr.block}
            </button>
          ` : ''}
          <form id="sh-form" style="display:flex; flex-direction:column; gap:9px;">
            <div><label class="label">${tr.customName}</label><input name="name" class="input" value="${esc(saved.name || dev.name || dev.hostname || '')}" /></div>
            <div class="grid2">
              <div><label class="label">${tr.group}</label><select name="group" class="input">${Object.entries(tr.groups).map(([k, v]) => `<option value="${k}" ${saved.group === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
              <div><label class="label">${tr.macAddr}</label><input name="mac" class="input ltr mono" placeholder="AA:BB:CC:DD:EE:FF" value="${esc(mac)}" /></div>
              <div><label class="label">${tr.speedGoal}</label><input name="speedGoal" type="number" class="input ltr" value="${saved.speedGoal || 0}" /></div>
              <div><label class="label">${tr.ulGoal}</label><input name="ulGoal" type="number" class="input ltr" value="${saved.ulGoal || 0}" /></div>
            </div>
            ${linked && profile.supportsSpeedLimit ? `<button type="button" id="sh-apply-speed" class="btn btn-ghost btn-full" data-mac="${esc(mac)}" data-ip="${esc(dev.ip || '')}">${tr.applySpeed}</button>` : ''}
            <div><label class="label">${tr.notes}</label><input name="notes" class="input" value="${esc(saved.notes || '')}" /></div>
            <button type="submit" class="btn btn-primary btn-full">${tr.save}</button>
          </form>
        </div>
      </div>
    `;
  }

  function render() {
    const root = document.getElementById('app');
    if (!unlocked) {
      root.innerHTML = renderAuth();
      document.getElementById('a-lang').addEventListener('click', () => { data.lang = data.lang === 'ar' ? 'en' : 'ar'; syncDir(); save(); render(); });
      document.getElementById('a-form').addEventListener('submit', (e) => {
        e.preventDefault();
        const pw = document.getElementById('a-pw').value;
        const err = document.getElementById('a-err');
        if (!auth.configured) {
          if (pw !== document.getElementById('a-pw2').value) { err.textContent = T().pwMismatch; err.classList.remove('hidden'); return; }
          const r = N ? JSON.parse(N.setupPassword(pw)) : (localStorage.setItem('ng_apk_pw', pw), { ok: true });
          if (r.ok) { auth.configured = true; unlocked = true; refreshWifi(); autoCheckUpdateOnce(); render(); }
          else { err.textContent = r.error || T().wrongPw; err.classList.remove('hidden'); }
        } else {
          const r = N ? JSON.parse(N.verifyPassword(pw)) : { ok: pw === localStorage.getItem('ng_apk_pw') };
          if (r.ok) { unlocked = true; refreshWifi(); autoCheckUpdateOnce(); render(); }
          else { err.textContent = r.lockSecondsLeft > 0 ? T().lockedOut(r.lockSecondsLeft) : T().wrongPw; err.classList.remove('hidden'); }
        }
      });
      return;
    }

    const tr = T();
    const icons = {
      home: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>',
      devices: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
      speed: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>',
      router: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M15 10v4"/><path d="M17.84 7.17a4 4 0 0 0-5.66 0"/></svg>',
      security: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'
    };
    const showUpdBanner = !updBannerDismissed && updResult && updResult.ok && updResult.updateAvailable && updResult.downloadUrl;
    const updBannerHtml = showUpdBanner ? `
      <div class="card" style="border-color:var(--primary);">
        <div class="row between">
          <strong style="font-size:13px;">${esc(tr.updBanner(updResult.latestTag || ''))}</strong>
          <button id="btn-banner-later" class="btn btn-ghost btn-sm">${tr.updLater}</button>
        </div>
        ${updDownloading ? `<div class="progress"><span id="upd-prog-bar" style="width:${updPercent}%;"></span></div><div id="upd-prog-txt" class="muted ltr">${updPercent}%</div>` : ''}
        <button id="btn-banner-update" class="btn btn-primary btn-sm btn-full" ${updDownloading ? 'disabled' : ''}>${updDownloading ? tr.updDownloading : tr.updNow}</button>
      </div>
    ` : '';
    const body = tab === 'home' ? renderHome() : tab === 'devices' ? renderDevices() : tab === 'speed' ? renderSpeed() : tab === 'router' ? renderRouter() : renderSecurity();

    root.innerHTML = `
      <header class="topbar">
        <div class="brand">
          <div class="brand-dot">${icons.security}</div>
          <div><div class="top-title">${tr.brand}</div><div class="top-sub">${tr.brandSub}</div></div>
        </div>
        <div class="top-actions"><button id="t-lang" class="btn btn-ghost btn-sm">${tr.langBtn}</button></div>
      </header>
      <main class="main">${updBannerHtml}${body}</main>
      <nav class="bottom-nav">
        ${Object.keys(tr.nav).map(k => `<button class="bnav-btn ${tab === k ? 'active' : ''}" data-tab="${k}">${icons[k]}<span>${tr.nav[k]}</span></button>`).join('')}
      </nav>
      ${renderDeviceSheet()}
    `;

    bind();
    if (tab === 'speed') drawSpeedChart();
  }

  function bind() {
    const tr = T();
    const blater = document.getElementById('btn-banner-later');
    if (blater) blater.addEventListener('click', () => { updBannerDismissed = true; render(); });
    const bnow = document.getElementById('btn-banner-update');
    if (bnow && updResult) bnow.addEventListener('click', () => {
      updDownloading = true; updPercent = 0; render();
      if (N && N.downloadAndInstallUpdate) N.downloadAndInstallUpdate(updResult.downloadUrl || '', updResult.fileName || 'NetGuard-Admin-update.apk', updResult.sha256 || '', !!updResult.isApiRaw, '__onUpdateDownload');
    });
    document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click', () => { tab = b.dataset.tab; if (tab === 'router' || tab === 'home') refreshWifi(); render(); }));
    document.getElementById('t-lang').addEventListener('click', () => { data.lang = data.lang === 'ar' ? 'en' : 'ar'; syncDir(); save(); render(); });

    const rw = document.getElementById('btn-ref-wifi'); if (rw) rw.addEventListener('click', () => { refreshWifi(); render(); });
    const bg = document.getElementById('btn-grant'); if (bg && N) bg.addEventListener('click', () => N.requestLocationPermission());
    const og = document.getElementById('btn-open-gw'); if (og) og.addEventListener('click', () => { if (N) N.openRouterAdmin('https://' + wifi.gatewayIp); });
    const gr = document.getElementById('btn-go-router-setup'); if (gr) gr.addEventListener('click', () => { tab = 'router'; render(); });
    const gds = document.getElementById('btn-go-devices-sync'); if (gds) gds.addEventListener('click', () => { tab = 'devices'; syncFromRouter(); });
    const bs = document.getElementById('btn-scan'); if (bs) bs.addEventListener('click', startScan);
    const bsr = document.getElementById('btn-sync-router'); if (bsr) bsr.addEventListener('click', syncFromRouter);

    const qRenew = document.getElementById('q-renew');
    const qDays = document.getElementById('q-days');
    if (qRenew && qDays) {
      qRenew.addEventListener('input', () => { const d = calcDaysUntilRenewal(qRenew.value); if (d !== null) qDays.value = String(d); });
      qDays.addEventListener('input', () => { qRenew.value = ''; });
    }
    const sq = document.getElementById('btn-save-q');
    if (sq) sq.addEventListener('click', () => {
      data.pkgGb = Math.max(1, Number(document.getElementById('q-pkg').value || 200));
      data.usedGb = Math.max(0, Number(document.getElementById('q-used').value || 0));
      const renewRaw = qRenew ? qRenew.value.trim() : '';
      const renewNum = Number(renewRaw);
      if (renewRaw && Number.isFinite(renewNum) && renewNum >= 1 && renewNum <= 31) {
        data.renewalDay = Math.floor(renewNum);
        const calc = calcDaysUntilRenewal(data.renewalDay);
        data.daysLeft = calc !== null ? calc : Math.max(0, Number(qDays ? qDays.value : 0));
      } else {
        data.renewalDay = '';
        data.daysLeft = Math.max(0, Math.min(31, Math.floor(Number(qDays ? qDays.value : 0))));
      }
      save(); render(); toast(tr.saved);
    });

    document.querySelectorAll('[data-toggle-block]').forEach(btn => btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const mac = btn.dataset.toggleBlock;
      const ip = btn.dataset.ip || '';
      const name = btn.dataset.name || '';
      const nextBlocked = btn.dataset.blocked !== '1';
      busyMac = mac; render();
      if (N) N.routerSetBlocked(mac, ip, name, nextBlocked, '__onBlockResult');
      else setTimeout(() => window.__onBlockResult({ ok: true, message: nextBlocked ? 'Blocked (demo)' : 'Unblocked (demo)' }), 400);
    }));

    document.querySelectorAll('[data-key]').forEach(el => el.addEventListener('click', () => { selectedKey = el.dataset.key; render(); }));

    const sp = document.getElementById('btn-speed');
    if (sp) sp.addEventListener('click', () => { testingSpeed = true; render(); if (N) N.runSpeedTest(wifi.gatewayIp, '__onSpeedResult'); });
    const dg = document.getElementById('btn-diag');
    if (dg) dg.addEventListener('click', () => { if (N) N.runDiagnostics(wifi.gatewayIp, '__onDiagResult'); });

    const det = document.getElementById('btn-detect');
    if (det) det.addEventListener('click', () => { detecting = true; routerStatusMsg = ''; render(); if (N) N.detectRouterModel('__onDetectResult'); });
    const bss = document.getElementById('btn-save-sync');
    if (bss) bss.addEventListener('click', () => {
      const payload = {
        driverId: document.getElementById('rp-driver').value,
        baseUrl: document.getElementById('rp-url').value.trim(),
        username: document.getElementById('rp-user').value.trim() || 'admin',
        password: document.getElementById('rp-pass').value,
        trustLocalCert: document.getElementById('rp-trust').checked
      };
      if (N) {
        const res = JSON.parse(N.saveRouterProfile(JSON.stringify(payload)));
        profile = JSON.parse(N.getRouterProfile());
        if (res.ok && payload.driverId !== 'universal_web') syncFromRouter();
        else { toast(res.ok ? tr.saved : (res.error || 'Error')); render(); }
      }
    });
    const rbd = document.getElementById('btn-reboot-direct');
    if (rbd) rbd.addEventListener('click', () => { if (confirm(tr.confirmReboot) && N) N.routerReboot('__onRebootResult'); });
    const cp = document.getElementById('btn-clear-prof');
    if (cp) cp.addEventListener('click', () => { if (confirm(tr.confirmClear) && N) { N.clearRouterProfile(); data.routerDevices = []; routerDiagText = ''; save(); refreshWifi(); render(); toast(tr.saved); } });
    const dr = document.getElementById('btn-diag-router');
    if (dr) dr.addEventListener('click', () => { diagnosingRouter = true; routerDiagText = ''; render(); if (N && N.routerDiagnose) N.routerDiagnose('__onRouterDiag'); });
    const cd = document.getElementById('btn-copy-diag');
    if (cd) cd.addEventListener('click', () => { if (N) N.copyToClipboard(routerDiagText); toast(tr.copied); });

    const od = document.getElementById('btn-open-detected'); if (od) od.addEventListener('click', () => { if (N) N.openRouterAdmin('https://' + wifi.gatewayIp); });
    const oc = document.getElementById('btn-open-custom'); if (oc) oc.addEventListener('click', () => {
      const u = document.getElementById('custom-gw').value.trim();
      if (N) N.openRouterAdmin(u.startsWith('http') ? u : 'https://' + u);
    });
    document.querySelectorAll('[data-open-ip]').forEach(b => b.addEventListener('click', () => { if (N) N.openRouterAdmin('http://' + b.dataset.openIp); }));

    const uc = document.getElementById('btn-upd-check');
    if (uc) uc.addEventListener('click', () => { updChecking = true; updMsg = ''; render(); if (N && N.checkForUpdate) N.checkForUpdate('__onUpdateCheck'); });
    const ui = document.getElementById('btn-upd-install');
    if (ui && updResult) ui.addEventListener('click', () => {
      updDownloading = true; updPercent = 0; render();
      if (N && N.downloadAndInstallUpdate) N.downloadAndInstallUpdate(updResult.downloadUrl || '', updResult.fileName || 'NetGuard-Admin-update.apk', updResult.sha256 || '', !!updResult.isApiRaw, '__onUpdateDownload');
    });
    const ur = document.getElementById('btn-upd-releases');
    if (ur) ur.addEventListener('click', () => { if (N && N.openExternalUrl) N.openExternalUrl((updResult && (updResult.releasesPage || updResult.releaseUrl)) || updInfo.releasesPage || 'https://github.com/ahmednasser96ai/netguard-admin/releases'); });
    const uts = document.getElementById('btn-upd-tok-save');
    if (uts) uts.addEventListener('click', () => {
      const val = (document.getElementById('upd-token-inp')?.value || '').trim();
      if (N && N.saveUpdateToken) {
        const r = JSON.parse(N.saveUpdateToken(val));
        updInfo.hasToken = !!r.hasToken;
        updResult = null; updMsg = '';
        toast(tr.saved); render();
      }
    });
    const utc = document.getElementById('btn-upd-tok-clear');
    if (utc) utc.addEventListener('click', () => {
      if (N && N.saveUpdateToken) {
        const r = JSON.parse(N.saveUpdateToken(''));
        updInfo.hasToken = !!r.hasToken;
        updResult = null; updMsg = '';
        toast(tr.saved); render();
      }
    });

    const pf = document.getElementById('pw-form');
    if (pf) pf.addEventListener('submit', (e) => {
      e.preventDefault();
      const r = N ? JSON.parse(N.changePassword(document.getElementById('cur-pw').value, document.getElementById('new-pw').value)) : { ok: true };
      toast(r.ok ? tr.saved : (r.error || tr.wrongPw));
      if (r.ok) pf.reset();
    });
    const bt = document.getElementById('btn-theme'); if (bt) bt.addEventListener('click', () => { data.theme = data.theme === 'dark' ? 'light' : 'dark'; syncDir(); save(); render(); });
    const bl = document.getElementById('btn-lock'); if (bl) bl.addEventListener('click', () => { unlocked = false; selectedKey = null; render(); });
    const sc = document.getElementById('btn-share-csv');
    if (sc) sc.addEventListener('click', () => {
      const list = (data.routerDevices && data.routerDevices.length) ? data.routerDevices : (data.lastScan || []);
      const header = data.lang === 'en' ? 'Name,IP,MAC,Band,Blocked' : 'الاسم,IP,MAC,الشبكة,محظور';
      const rows = list.map(d => {
        const sv = data.savedDevices[d.mac || d.ip] || {};
        return `"${(sv.name || d.name || d.hostname || '').replace(/"/g, '""')}",${d.ip || ''},${sv.mac || d.mac || ''},${d.band || ''},${d.blocked ? 'yes' : 'no'}`;
      });
      if (N) N.shareText('NetGuard Devices Report', [header, ...rows].join('\n'));
    });

    // Sheet
    const sbg = document.getElementById('sheet-bg'); if (sbg) sbg.addEventListener('click', (e) => { if (e.target === sbg) { selectedKey = null; render(); } });
    const scl = document.getElementById('sh-close'); if (scl) scl.addEventListener('click', () => { selectedKey = null; render(); });
    const sci = document.getElementById('sh-copy-ip'); if (sci) sci.addEventListener('click', () => { if (N) N.copyToClipboard(sci.dataset.val); toast(tr.copied); });
    const scm = document.getElementById('sh-copy-mac'); if (scm) scm.addEventListener('click', () => { if (N) N.copyToClipboard(scm.dataset.val); toast(tr.copied); });
    const stb = document.getElementById('sh-toggle-block');
    if (stb) stb.addEventListener('click', () => {
      const nextBlocked = stb.dataset.blocked !== '1';
      busyMac = stb.dataset.mac; selectedKey = null; render();
      if (N) N.routerSetBlocked(stb.dataset.mac, stb.dataset.ip, stb.dataset.name, nextBlocked, '__onBlockResult');
    });
    const sas = document.getElementById('sh-apply-speed');
    if (sas) sas.addEventListener('click', () => {
      const dl = Number(document.querySelector('#sh-form input[name="speedGoal"]').value || 0);
      const ul = Number(document.querySelector('#sh-form input[name="ulGoal"]').value || 0);
      if (N) N.routerSetSpeedLimit(sas.dataset.mac, sas.dataset.ip, dl, ul, '__onSpeedLimitResult');
    });
    const swol = document.getElementById('sh-wol');
    if (swol) swol.addEventListener('click', () => {
      const macInp = document.querySelector('#sh-form input[name="mac"]');
      const r = N ? JSON.parse(N.sendWakeOnLan((macInp ? macInp.value : '').trim())) : { ok: false };
      toast(r.ok ? tr.wolSent : tr.wolErr);
    });
    const sf = document.getElementById('sh-form');
    if (sf) sf.addEventListener('submit', (e) => {
      e.preventDefault();
      const fd = new FormData(sf);
      data.savedDevices[selectedKey] = {
        name: String(fd.get('name') || '').trim(),
        group: String(fd.get('group') || 'family'),
        mac: String(fd.get('mac') || '').trim().toUpperCase(),
        speedGoal: Number(fd.get('speedGoal') || 0),
        ulGoal: Number(fd.get('ulGoal') || 0),
        notes: String(fd.get('notes') || '').trim()
      };
      save(); selectedKey = null; render(); toast(tr.saved);
    });
  }

  render();
})();
