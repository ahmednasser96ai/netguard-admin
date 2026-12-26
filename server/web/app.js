(() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtGB = (n) => `${Number(n || 0).toFixed(n >= 10 ? 1 : 2)} GB`;

  const I18N = {
    ar: {
      brand: 'حارس الشبكة',
      brandSub: 'حساب الأدمن الوحيد',
      topbarSub: 'خادم محلي محمي • أدمن واحد فقط',
      langSwitch: 'EN',
      themeDark: 'داكن',
      themeLight: 'فاتح',
      lock: 'قفل',
      logoutSide: 'قفل / تسجيل خروج',
      offlineBanner: 'تعذّر الاتصال بالخادم المحلي — تأكد من تشغيل server.py',
      authSetupSub: 'إعداد أول مرة: أنشئ كلمة مرور الأدمن الوحيد والرئيسي',
      authLoginSub: 'سجّل الدخول بحساب الأدمن الرئيسي فقط',
      authSetupHint: 'لا يسمح النظام بإنشاء أي حسابات أخرى. كلمة المرور تُشفّر محلياً بـ scrypt مع Salt عشوائي.',
      authLoginHint: 'اللوحة محمية بجلسة HttpOnly وحماية من التخمين (قفل بعد 5 محاولات خاطئة).',
      adminAccount: 'حساب الأدمن',
      adminSole: 'admin (الأدمن الوحيد)',
      newPassLabel: 'كلمة مرور جديدة (6 أحرف فأكثر)',
      passLabel: 'كلمة المرور',
      confirmPassLabel: 'تأكيد كلمة المرور',
      setupBtn: 'إنشاء حساب الأدمن وبدء التشغيل',
      loginBtn: 'دخول إلى لوحة الأدمن',
      passMismatch: 'كلمتا المرور غير متطابقتين.',
      welcomeAdmin: 'أهلاً بك يا أدمن.',
      nav: {
        overview: 'نظرة عامة والسرعة',
        devices: 'الأجهزة والتحكم',
        analytics: 'الباقة والتقارير',
        schedules: 'الجدولة والأمان',
        router: 'الراوتر والتشخيص'
      },
      groups: {
        admin: 'الأدمن (أولوية)',
        family: 'العائلة',
        kids: 'الأطفال',
        gaming: 'الألعاب والعمل',
        guest: 'الضيوف',
        iot: 'أجهزة ذكية',
        quarantine: 'قيد المراجعة'
      },
      types: {
        laptop: 'لابتوب', phone: 'هاتف', tv: 'تلفزيون ذكي', tablet: 'تابلت',
        console: 'ألعاب / كونسول', desktop: 'كمبيوتر مكتبي', camera: 'كاميرا / IoT', unknown: 'غير معروف'
      },
      scenes: {
        normal: 'عادي', gaming: 'ألعاب واجتماع', saver: 'توفير الباقة',
        guest: 'تقييد الضيوف', pause_all: 'فصل الكل (عدا الأدمن)'
      },
      actions: {
        disconnect: 'فصل تلقائي عند انتهاء السعة',
        throttle: 'تخفيض السرعة إلى 0.5 Mbps',
        notify: 'تنبيه فقط'
      },
      status: {
        pending: 'بانتظار موافقتك', blocked: 'محظور', paused: 'مفصول مؤقتاً',
        throttled: 'مقيد (وصل للحد)', offline: 'غير متصل', active: 'متصل'
      },
      dnsProfiles: {
        isp: 'تلقائي (ISP)',
        cloudflare: 'Cloudflare السريع (1.1.1.1)',
        adguard: 'AdGuard لحجب الإعلانات (94.140.14.14)',
        family: 'Cloudflare العائلي الآمن (1.1.1.3)',
        custom: 'DNS مخصص'
      },
      loading: 'جارٍ تحميل البيانات...',
      pendingAlert: (n) => `تنبيه أمني: يوجد ${n} جهاز جديد بانتظار موافقتك.`,
      reviewNew: 'مراجعة الأجهزة الجديدة',
      dlLive: 'التحميل اللحظي',
      ulLive: 'الرفع اللحظي',
      ofPlan: 'من أصل',
      connectedDevs: 'الأجهزة المتصلة',
      blockedWord: 'محظور/موقوف',
      throttledWord: 'مقيد',
      quotaUsed: 'استهلاك الباقة',
      liveSpeedTitle: 'مراقبة سرعة الإنترنت الحية',
      activeAdapter: 'المحوّل النشط',
      runSpeedtest: 'فحص السرعة',
      testing: 'جارٍ الفحص...',
      copySummary: 'نسخ الملخص',
      copiedSummary: 'تم نسخ ملخص حالة الشبكة.',
      copied: 'تم النسخ.',
      downloadSeries: '● التحميل (Download)',
      uploadSeries: '● الرفع (Upload)',
      oldest: 'الأقدم',
      now: 'الآن',
      quickScenes: 'أوضاع التحكم السريع',
      currentScene: 'الوضع الحالي',
      quotaForecast: 'توقعات الباقة',
      daysLeft: 'متبقي للتجديد',
      days: 'أيام',
      dailyAllow: 'المسموح يومياً',
      projectedEnd: 'المتوقع بنهاية الشهر',
      perDay: 'GB/يوم',
      topConsumers: 'أكثر 5 أجهزة استهلاكاً',
      smartAdvisor: 'المستشار الذكي',
      searchPlaceholder: 'ابحث بالاسم أو IP أو MAC...',
      addDevice: '+ إضافة جهاز',
      resetAll: 'تصفير الكل',
      exportCsv: 'تصدير CSV',
      backupJson: 'نسخة احتياطية JSON',
      restoreJson: 'استعادة JSON',
      filters: { all: 'الكل', online: 'متصل', pending: 'جديد / مراجعة', blocked: 'محظور/موقوف', throttled: 'مقيد السرعة' },
      thDevice: 'الجهاز', thAddr: 'IP / MAC', thStatus: 'الحالة', thSpeed: 'السرعة / الحد', thUsage: 'الاستهلاك (شهر / يوم)', thCtrl: 'تحكم',
      unlimited: 'غير محدود',
      today: 'اليوم',
      approve: 'سماح', block: 'حظر', unblock: 'تشغيل', pauseShort: 'فصل', editLimit: 'تحديد',
      groupPolicyTitle: 'تطبيق سياسة سرعة وسعة على مجموعة كاملة',
      groupLabel: 'المجموعة',
      applyGroup: 'تطبيق على المجموعة',
      groupApplied: (n) => `تم تطبيق السياسة على ${n} جهاز.`,
      pkgTitle: 'إعدادات الباقة الشهرية',
      pkgDesc: 'تعديل حجم الباقة والسرعة المتعاقد عليها لحساب التوقعات اليومية',
      ispName: 'اسم الباقة',
      pkgGb: 'السعة الشهرية (GB)',
      contractDown: 'السرعة المتعاقدة (Mbps)',
      cycleDay: 'اليوم الحالي في الدورة',
      savePkg: 'حفظ إعدادات الباقة',
      dailyTrendTitle: 'الاستهلاك اليومي (آخر 13 يوماً)',
      dailyTrendDesc: 'الخط المتقطع يمثل الحد اليومي المثالي للحفاظ على الباقة',
      groupDist: 'توزيع الاستهلاك حسب المجموعة',
      speedHistory: 'سجل فحوصات السرعة',
      time: 'الوقت', dl: 'تحميل', ul: 'رفع',
      schedTitle: 'الجدولة الزمنية والرقابة الأبوية',
      schedDesc: 'يطبقها الخادم تلقائياً حتى عند إغلاق المتصفح',
      addSched: '+ إضافة جدول',
      fullCut: 'فصل كامل',
      capPrefix: 'تقييد',
      delete: 'حذف',
      target: 'الهدف',
      secPolicies: 'سياسات الحماية والتنبيه',
      pQuarantine: ['عزل الأجهزة الجديدة (Whitelist)', 'أي جهاز جديد ينتظر موافقتك قبل منحه إنترنت'],
      pNewAlert: ['تنبيه دخول جهاز غير معروف', 'إضافة تنبيه فوري عند اكتشاف MAC جديد'],
      pQuota80: ['تنبيه 80% من الباقة', 'تحذير قبل نفاد السعة الشهرية'],
      changePassTitle: 'تغيير كلمة مرور الأدمن الوحيد',
      curPass: 'كلمة المرور الحالية',
      newPass: 'كلمة المرور الجديدة',
      autoLockMin: 'القفل التلقائي (دقائق)',
      saveSecurity: 'تحديث الأمان',
      sessionsTitle: 'الجلسات النشطة للأدمن',
      revokeOthers: 'طرد باقي الجلسات',
      currentSession: 'الجلسة الحالية',
      lastActive: 'آخر نشاط',
      routerTitle: 'إعدادات الراوتر و DNS الآمن',
      routerDesc: 'تُمرَّر بيانات دخول الراوتر عبر متغير البيئة NETGUARD_ROUTER_PASS لحمايتها',
      adapterLabel: 'نوع المحوّل (Adapter)',
      dnsProfileLabel: 'ملف DNS (حجب الإعلانات / الأمان)',
      dnsCustomLabel: 'خوادم DNS',
      saveSettings: 'حفظ الإعدادات',
      rebootRouter: 'إعادة تشغيل الراوتر',
      guestCardTitle: 'بطاقة واي فاي الضيوف',
      guestSsid: 'اسم شبكة الضيوف',
      guestPass: 'كلمة مرور الضيوف',
      guestExpiry: 'مدة الصلاحية (ساعة)',
      copyGuest: 'نسخ بيانات الضيوف',
      showPass: 'إظهار', hidePass: 'إخفاء',
      diagTitle: 'تشخيص الشبكة (Ping / DNS)',
      diagDesc: 'اعرف فوراً إذا كان البطء من الراوتر أم من شركة الإنترنت',
      runDiag: 'فحص الآن',
      reachable: 'متصل', unreachable: 'لا يستجيب',
      alertsTitle: 'الإشعارات',
      markAllRead: 'تحديد الكل كمقروء',
      logsTitle: 'سجل النشاط (Audit Log)',
      logAll: 'الكل', logSec: 'الأمان', logQuota: 'السعة', logSched: 'الجدولة', logSpeed: 'السرعة',
      close: 'إغلاق',
      quickCut: 'فصل فوري أو مؤقت',
      reconnect: 'إعادة التوصيل',
      pause15: 'فصل 15 د',
      pause1h: 'فصل ساعة',
      adminProtected: 'جهاز الأدمن محمي من الفصل أو الحظر',
      copyMac: 'نسخ MAC',
      wolBtn: 'تشغيل الجهاز عن بُعد (WoL)',
      devName: 'الاسم',
      devType: 'النوع',
      dlLimit: 'حد التحميل (Mbps)',
      ulLimit: 'حد الرفع (Mbps)',
      dailyLimit: 'حد يومي (GB)',
      monthlyLimit: 'حد شهري (GB)',
      onQuota: 'عند انتهاء السعة',
      vipLabel: 'أولوية VIP',
      protLabel: 'حماية من الفصل',
      saveChanges: 'حفظ التعديلات',
      resetUsage: 'تصفير الاستهلاك',
      deleteDevice: 'حذف الجهاز',
      devLogTitle: 'آخر أحداث هذا الجهاز',
      noLogs: 'لا توجد أحداث مسجلة بعد.',
      addDeviceTitle: 'إضافة / حجز جهاز يدوياً',
      notesLabel: 'ملاحظات',
      from: 'من', to: 'إلى', action: 'الإجراء',
      save: 'حفظ',
      confirmResetAll: 'تصفير استهلاك جميع الأجهزة؟',
      confirmReboot: 'هل تريد إعادة تشغيل الراوتر؟',
      confirmDelDev: 'حذف سجل هذا الجهاز نهائياً؟',
      savedOk: 'تم الحفظ بنجاح.',
      sceneOk: 'تم تفعيل الوضع بنجاح.',
      restoreOk: 'تمت استعادة النسخة الاحتياطية.'
    },
    en: {
      brand: 'NetGuard',
      brandSub: 'Sole Admin Console',
      topbarSub: 'Protected local server • Single admin only',
      langSwitch: 'عربي',
      themeDark: 'Dark',
      themeLight: 'Light',
      lock: 'Lock',
      logoutSide: 'Lock / Sign out',
      offlineBanner: 'Cannot reach local server — make sure server.py is running',
      authSetupSub: 'First-time setup: create the sole main admin password',
      authLoginSub: 'Sign in with the main admin account only',
      authSetupHint: 'No additional accounts can be created. Your password is encrypted locally using scrypt + random salt.',
      authLoginHint: 'Protected with an HttpOnly session cookie and brute-force lockout (5 failed attempts).',
      adminAccount: 'Admin Account',
      adminSole: 'admin (Sole Admin)',
      newPassLabel: 'New password (min 6 characters)',
      passLabel: 'Password',
      confirmPassLabel: 'Confirm password',
      setupBtn: 'Create Admin Account & Start',
      loginBtn: 'Unlock Admin Panel',
      passMismatch: 'Passwords do not match.',
      welcomeAdmin: 'Welcome back, Admin.',
      nav: {
        overview: 'Overview & Speed',
        devices: 'Devices & Control',
        analytics: 'Quota & Reports',
        schedules: 'Schedules & Security',
        router: 'Router & Diagnostics'
      },
      groups: {
        admin: 'Admin (Priority)',
        family: 'Family',
        kids: 'Kids',
        gaming: 'Gaming & Work',
        guest: 'Guests',
        iot: 'Smart IoT',
        quarantine: 'Quarantine'
      },
      types: {
        laptop: 'Laptop', phone: 'Phone', tv: 'Smart TV', tablet: 'Tablet',
        console: 'Console', desktop: 'Desktop PC', camera: 'Camera / IoT', unknown: 'Unknown'
      },
      scenes: {
        normal: 'Normal', gaming: 'Gaming / Call Boost', saver: 'Quota Saver',
        guest: 'Guest Cap', pause_all: 'Pause All (except Admin)'
      },
      actions: {
        disconnect: 'Auto-disconnect on quota',
        throttle: 'Throttle to 0.5 Mbps',
        notify: 'Notify admin only'
      },
      status: {
        pending: 'Pending Approval', blocked: 'Blocked', paused: 'Paused',
        throttled: 'Throttled', offline: 'Offline', active: 'Online'
      },
      dnsProfiles: {
        isp: 'Auto (ISP DNS)',
        cloudflare: 'Cloudflare Fast (1.1.1.1)',
        adguard: 'AdGuard Ad-Block (94.140.14.14)',
        family: 'Cloudflare Family Safe (1.1.1.3)',
        custom: 'Custom DNS'
      },
      loading: 'Loading...',
      pendingAlert: (n) => `Security alert: ${n} new device(s) awaiting approval.`,
      reviewNew: 'Review New Devices',
      dlLive: 'Live Download',
      ulLive: 'Live Upload',
      ofPlan: 'of plan',
      connectedDevs: 'Connected Devices',
      blockedWord: 'blocked/paused',
      throttledWord: 'throttled',
      quotaUsed: 'Monthly Quota',
      liveSpeedTitle: 'Live Internet Speed Monitor',
      activeAdapter: 'Active Adapter',
      runSpeedtest: 'Run Speed Test',
      testing: 'Testing...',
      copySummary: 'Copy Summary',
      copiedSummary: 'Network status summary copied.',
      copied: 'Copied.',
      downloadSeries: '● Download',
      uploadSeries: '● Upload',
      oldest: 'Oldest',
      now: 'Now',
      quickScenes: 'Quick Control Scenes',
      currentScene: 'Active mode',
      quotaForecast: 'Quota Forecast',
      daysLeft: 'Days to reset',
      days: 'days',
      dailyAllow: 'Allowed / day',
      projectedEnd: 'Projected month-end',
      perDay: 'GB/day',
      topConsumers: 'Top 5 Consumers',
      smartAdvisor: 'Smart Advisor',
      searchPlaceholder: 'Search by name, IP, or MAC...',
      addDevice: '+ Add Device',
      resetAll: 'Reset All',
      exportCsv: 'Export CSV',
      backupJson: 'Backup JSON',
      restoreJson: 'Restore JSON',
      filters: { all: 'All', online: 'Online', pending: 'Pending', blocked: 'Blocked/Paused', throttled: 'Throttled' },
      thDevice: 'Device', thAddr: 'IP / MAC', thStatus: 'Status', thSpeed: 'Speed / Limit', thUsage: 'Usage (Mo / Day)', thCtrl: 'Actions',
      unlimited: 'Unlimited',
      today: 'Today',
      approve: 'Allow', block: 'Block', unblock: 'Resume', pauseShort: 'Pause', editLimit: 'Limits',
      groupPolicyTitle: 'Bulk Group Speed & Quota Policy',
      groupLabel: 'Group',
      applyGroup: 'Apply to Group',
      groupApplied: (n) => `Policy applied to ${n} device(s).`,
      pkgTitle: 'Monthly Plan Settings',
      pkgDesc: 'Configure plan size and contracted speed for accurate daily projections',
      ispName: 'Plan / ISP Name',
      pkgGb: 'Monthly Quota (GB)',
      contractDown: 'Contracted Speed (Mbps)',
      cycleDay: 'Current Cycle Day',
      savePkg: 'Save Plan Settings',
      dailyTrendTitle: 'Daily Usage Trend (Last 13 days)',
      dailyTrendDesc: 'Dashed line marks the ideal daily target to stay within plan',
      groupDist: 'Usage Breakdown by Group',
      speedHistory: 'Speed Test History',
      time: 'Time', dl: 'Down', ul: 'Up',
      schedTitle: 'Automated Schedules & Parental Control',
      schedDesc: 'Enforced by the backend server even when the browser is closed',
      addSched: '+ Add Schedule',
      fullCut: 'Full disconnect',
      capPrefix: 'Cap',
      delete: 'Delete',
      target: 'Target',
      secPolicies: 'Security & Alert Policies',
      pQuarantine: ['New Device Quarantine (Whitelist)', 'New MACs wait for admin approval before getting internet'],
      pNewAlert: ['Alert on unknown device', 'Create an alert when an unknown MAC connects'],
      pQuota80: ['80% quota alert', 'Warn admin before monthly quota runs out'],
      changePassTitle: 'Change Sole Admin Password',
      curPass: 'Current Password',
      newPass: 'New Password',
      autoLockMin: 'Auto-lock timeout (min)',
      saveSecurity: 'Update Security',
      sessionsTitle: 'Active Admin Sessions',
      revokeOthers: 'Revoke Others',
      currentSession: 'Current',
      lastActive: 'Last active',
      routerTitle: 'Router & Safe DNS Settings',
      routerDesc: 'Pass router credentials via NETGUARD_ROUTER_PASS env var instead of storing in DB',
      adapterLabel: 'Router Adapter',
      dnsProfileLabel: 'DNS Profile (Ad-Block / Safe)',
      dnsCustomLabel: 'DNS Servers',
      saveSettings: 'Save Settings',
      rebootRouter: 'Reboot Router',
      guestCardTitle: 'Guest Wi-Fi Access Card',
      guestSsid: 'Guest SSID',
      guestPass: 'Guest Password',
      guestExpiry: 'Expiry (hours)',
      copyGuest: 'Copy Guest Info',
      showPass: 'Show', hidePass: 'Hide',
      diagTitle: 'Network Diagnostics (Ping / DNS)',
      diagDesc: 'Quickly see if slowness comes from your router or your ISP',
      runDiag: 'Run Diagnostics',
      reachable: 'Reachable', unreachable: 'Unreachable',
      alertsTitle: 'Alerts',
      markAllRead: 'Mark All Read',
      logsTitle: 'Audit Log',
      logAll: 'All', logSec: 'Security', logQuota: 'Quota', logSched: 'Schedule', logSpeed: 'Speed',
      close: 'Close',
      quickCut: 'Instant / Timed Disconnect',
      reconnect: 'Reconnect',
      pause15: 'Pause 15m',
      pause1h: 'Pause 1h',
      adminProtected: 'Admin device is protected from blocking',
      copyMac: 'Copy MAC',
      wolBtn: 'Wake-on-LAN (WoL)',
      devName: 'Name',
      devType: 'Type',
      dlLimit: 'Download Limit (Mbps)',
      ulLimit: 'Upload Limit (Mbps)',
      dailyLimit: 'Daily Limit (GB)',
      monthlyLimit: 'Monthly Limit (GB)',
      onQuota: 'When quota reached',
      vipLabel: 'VIP Priority',
      protLabel: 'Protect from block',
      saveChanges: 'Save Changes',
      resetUsage: 'Reset Usage',
      deleteDevice: 'Delete Device',
      devLogTitle: 'Recent Activity for This Device',
      noLogs: 'No activity recorded yet.',
      addDeviceTitle: 'Add / Reserve Device Manually',
      notesLabel: 'Notes',
      from: 'From', to: 'To', action: 'Action',
      save: 'Save',
      confirmResetAll: 'Reset usage counters for all devices?',
      confirmReboot: 'Reboot the router now?',
      confirmDelDev: 'Permanently remove this device record?',
      savedOk: 'Saved successfully.',
      sceneOk: 'Scene activated.',
      restoreOk: 'Backup restored successfully.'
    }
  };

  let lang = localStorage.getItem('ng_lang') || 'ar';
  let theme = localStorage.getItem('ng_theme') || 'dark';
  const T = () => I18N[lang] || I18N.ar;

  function applyLocaleTheme() {
    document.documentElement.setAttribute('lang', lang);
    document.documentElement.setAttribute('dir', lang === 'ar' ? 'rtl' : 'ltr');
    document.documentElement.setAttribute('data-theme', theme);
  }
  applyLocaleTheme();

  let auth = { configured: true, authenticated: false, lock_seconds_left: 0, adapter: 'demo' };
  let activeTab = 'overview';
  let overview = null;
  let devices = [];
  let analytics = null;
  let schedules = [];
  let alerts = [];
  let logs = [];
  let sessions = [];
  let diagnostics = null;
  let deviceLogs = [];
  let searchQuery = '';
  let deviceFilter = 'all';
  let logFilter = 'all';
  let selectedDeviceId = null;
  let showScheduleModal = false;
  let showAddDeviceModal = false;
  let showGuestPass = false;
  let serverOffline = false;

  function toast(msg, kind = 'info') {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const el = document.createElement('div');
    el.className = 'toast';
    if (kind === 'error') el.style.borderColor = 'var(--err)';
    else if (kind === 'success') el.style.borderColor = 'var(--ok)';
    else if (kind === 'warning') el.style.borderColor = 'var(--warn)';
    el.textContent = msg;
    root.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    try {
      const res = await fetch(url, Object.assign({}, opts, { headers, credentials: 'same-origin' }));
      serverOffline = false;
      if (res.status === 401 && !url.startsWith('/api/auth/')) {
        auth.authenticated = false;
        render();
        throw new Error('401');
      }
      const ct = res.headers.get('content-type') || '';
      const data = ct.includes('application/json') ? await res.json() : null;
      if (!res.ok) throw new Error((data && data.error) || 'Request failed');
      return data;
    } catch (ex) {
      if (ex instanceof TypeError) {
        serverOffline = true;
      }
      throw ex;
    }
  }

  async function toggleLanguage() {
    lang = lang === 'ar' ? 'en' : 'ar';
    localStorage.setItem('ng_lang', lang);
    applyLocaleTheme();
    try { await api('/api/lang', { method: 'POST', body: JSON.stringify({ language: lang }) }); } catch (e) {}
    if (auth.authenticated) {
      try { await refreshAll(); } catch (e) {}
    }
    render();
  }

  async function boot() {
    try {
      auth = await api('/api/auth/status');
      if (auth.language && !localStorage.getItem('ng_lang')) {
        lang = auth.language;
        applyLocaleTheme();
      }
      if (auth.authenticated) await refreshAll();
    } catch (e) {}
    render();
  }

  async function refreshAll() {
    const [ov, dv] = await Promise.all([api('/api/overview'), api('/api/devices')]);
    overview = ov;
    devices = dv.devices || [];
    if (activeTab === 'analytics') analytics = await api('/api/analytics');
    if (activeTab === 'schedules') {
      const [sc, ss] = await Promise.all([api('/api/schedules'), api('/api/auth/sessions')]);
      schedules = sc.schedules || [];
      sessions = ss.sessions || [];
    }
    if (activeTab === 'router') {
      const [al, lg] = await Promise.all([api('/api/alerts'), api(`/api/logs?type=${encodeURIComponent(logFilter)}`)]);
      alerts = al.alerts || [];
      logs = lg.logs || [];
    }
  }

  async function openDevice(id) {
    selectedDeviceId = id;
    deviceLogs = [];
    const dev = devices.find(x => x.id === id);
    render();
    if (dev) {
      try {
        const res = await api(`/api/logs?device=${encodeURIComponent(dev.name)}`);
        deviceLogs = (res.logs || []).slice(0, 6);
        if (selectedDeviceId === id) render();
      } catch (e) {}
    }
  }

  async function switchTab(tab) {
    activeTab = tab;
    try { await refreshAll(); } catch (e) {}
    render();
  }

  function statusBadge(d) {
    const s = T().status;
    if (d.status === 'pending') return `<span class="badge badge-err">${s.pending}</span>`;
    if (d.status === 'blocked') return `<span class="badge badge-err">${s.blocked}</span>`;
    if (d.status === 'paused') return `<span class="badge badge-warn">${s.paused}</span>`;
    if (d.status === 'throttled') return `<span class="badge badge-warn">${s.throttled}</span>`;
    if (!d.online) return `<span class="badge badge-muted">${s.offline}</span>`;
    return `<span class="badge badge-ok">${s.active}</span>`;
  }

  function cssVar(name, fb) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fb;
  }

  function drawSpeedChart() {
    const canvas = document.getElementById('live-speed-canvas');
    if (!canvas || !overview) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(260, Math.floor(rect.width));
    const h = Math.max(160, Math.floor(rect.height));
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const samples = overview.samples || [];
    const maxVal = Math.max(10, Number(overview.settings.contracted_down_mbps || 30), ...samples.map(s => s.down)) * 1.08;
    const padL = 36, padR = 12, padT = 14, padB = 24;
    const cw = w - padL - padR, ch = h - padT - padB;
    const cDown = cssVar('--chart-down', '#0284c7');
    const cUp = cssVar('--chart-up', '#0d9488');
    const cGrid = cssVar('--border', '#2a3744');
    const cMuted = cssVar('--muted', '#93a4b5');

    ctx.clearRect(0, 0, w, h);
    ctx.font = '12px system-ui, sans-serif';
    ctx.fillStyle = cMuted;
    ctx.strokeStyle = cGrid;
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ch * i) / 3;
      ctx.beginPath(); ctx.setLineDash([3, 4]); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillText(String(Math.round(maxVal * (1 - i / 3))), 4, y + 4);
    }
    const line = (key, color, alpha) => {
      if (samples.length < 2) return;
      ctx.beginPath();
      samples.forEach((s, i) => {
        const x = padL + (cw * i) / (samples.length - 1);
        const y = padT + ch - (Math.min(maxVal, s[key]) / maxVal) * ch;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color; ctx.lineWidth = 2.2; ctx.stroke();
      ctx.lineTo(padL + cw, padT + ch); ctx.lineTo(padL, padT + ch); ctx.closePath();
      ctx.globalAlpha = alpha; ctx.fillStyle = color; ctx.fill(); ctx.globalAlpha = 1;
    };
    line('down', cDown, 0.14);
    line('up', cUp, 0.12);
    ctx.textAlign = 'center';
    ctx.fillText(T().oldest, padL + 22, h - 6);
    ctx.fillText(T().now, w - padR - 14, h - 6);
  }

  function drawDailyChart() {
    const canvas = document.getElementById('daily-usage-canvas');
    if (!canvas || !overview) return;
    const data = (analytics && analytics.daily_usage) || overview.daily_usage || [];
    if (!data.length) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(260, Math.floor(rect.width));
    const h = Math.max(170, Math.floor(rect.height));
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const padL = 38, padR = 12, padT = 16, padB = 28;
    const cw = w - padL - padR, ch = h - padT - padB;
    const avgAllow = overview.settings.package_gb / Math.max(1, overview.settings.days_in_cycle || 30);
    const maxVal = Math.max(avgAllow * 1.4, ...data.map(d => d.gb)) * 1.1;
    const cBar = cssVar('--chart-down', '#0284c7');
    const cWarn = cssVar('--warn', '#d97706');
    const cGrid = cssVar('--border', '#2a3744');
    const cMuted = cssVar('--muted', '#93a4b5');

    ctx.clearRect(0, 0, w, h);
    ctx.font = '12px system-ui, sans-serif';
    ctx.strokeStyle = cGrid;
    ctx.fillStyle = cMuted;
    ctx.textAlign = 'left';
    for (let i = 0; i <= 2; i++) {
      const y = padT + (ch * i) / 2;
      ctx.beginPath(); ctx.setLineDash([3, 4]); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillText(Math.round(maxVal * (1 - i / 2)) + 'G', 2, y + 4);
    }
    const yAllow = padT + ch - (avgAllow / maxVal) * ch;
    ctx.strokeStyle = cWarn; ctx.lineWidth = 1.5; ctx.setLineDash([5, 4]);
    ctx.beginPath(); ctx.moveTo(padL, yAllow); ctx.lineTo(w - padR, yAllow); ctx.stroke(); ctx.setLineDash([]);

    const slot = cw / data.length;
    const bw = Math.max(8, Math.min(28, slot * 0.62));
    data.forEach((d, i) => {
      const x = padL + i * slot + (slot - bw) / 2;
      const bh = Math.max(4, (d.gb / maxVal) * ch);
      const y = padT + ch - bh;
      ctx.fillStyle = d.gb > avgAllow * 1.25 ? cWarn : cBar;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(x, y, bw, bh, [5, 5, 0, 0]);
      else ctx.rect(x, y, bw, bh);
      ctx.fill();
      ctx.fillStyle = cMuted; ctx.textAlign = 'center';
      ctx.fillText(String(d.day), x + bw / 2, h - 8);
    });
  }

  // ---------- Views ----------
  function renderAuth() {
    const tr = T();
    const isSetup = !auth.configured;
    return `
      <div class="auth-wrap">
        <div class="card auth-card">
          <div class="flex-row between">
            <div>
              <h1 style="margin:0; font-size:20px;">${tr.brand} — NetGuard</h1>
              <p class="card-desc">${isSetup ? tr.authSetupSub : tr.authLoginSub}</p>
            </div>
            <button id="auth-lang-btn" class="btn btn-ghost btn-sm">${tr.langSwitch}</button>
          </div>
          <div class="subtle" style="font-size:12px; color:var(--muted);">${isSetup ? tr.authSetupHint : tr.authLoginHint}</div>
          <form id="auth-form" class="stack-md">
            <div>
              <label class="field-label">${tr.adminAccount}</label>
              <input class="input" value="${tr.adminSole}" disabled />
            </div>
            <div>
              <label class="field-label" for="auth-pass">${isSetup ? tr.newPassLabel : tr.passLabel}</label>
              <input id="auth-pass" type="password" class="input" required minlength="${isSetup ? 6 : 1}" />
            </div>
            ${isSetup ? `<div><label class="field-label" for="auth-pass2">${tr.confirmPassLabel}</label><input id="auth-pass2" type="password" class="input" required minlength="6" /></div>` : ''}
            <div id="auth-err" class="hidden" style="color:var(--err); font-size:12px; font-weight:600;"></div>
            <button type="submit" class="btn btn-primary btn-full">${isSetup ? tr.setupBtn : tr.loginBtn}</button>
          </form>
        </div>
      </div>
    `;
  }

  function renderOverview() {
    const tr = T();
    if (!overview) return `<div class="card">${tr.loading}</div>`;
    const t = overview.totals;
    const s = overview.settings;
    const live = overview.live || { down: 0, up: 0, ping: 0 };
    const sceneKeys = ['normal', 'gaming', 'saver', 'guest', 'pause_all'];

    return `
      ${t.pending_count > 0 ? `
        <div class="card flex-row between" style="border-color:color-mix(in srgb, var(--err) 40%, var(--border)); background:color-mix(in srgb, var(--err) 8%, var(--card));">
          <div style="font-size:13px;"><strong>${esc(tr.pendingAlert(t.pending_count))}</strong></div>
          <button class="btn btn-danger btn-sm" id="btn-go-pending">${tr.reviewNew}</button>
        </div>
      ` : ''}

      <div class="grid-kpi">
        <div class="card">
          <div class="kpi-label"><span>${tr.dlLive}</span></div>
          <div class="kpi-value ltr"><span id="ov-down">${Number(live.down).toFixed(1)}</span> <small style="font-size:12px; color:var(--muted);">Mbps</small></div>
          <div class="kpi-meta">${tr.ofPlan} <span class="ltr">${s.contracted_down_mbps} Mbps</span></div>
        </div>
        <div class="card">
          <div class="kpi-label"><span>${tr.ulLive}</span></div>
          <div class="kpi-value ltr"><span id="ov-up">${Number(live.up).toFixed(2)}</span> <small style="font-size:12px; color:var(--muted);">Mbps</small></div>
          <div class="kpi-meta">Ping: <strong id="ov-ping" class="ltr">${live.ping}</strong> ms</div>
        </div>
        <div class="card">
          <div class="kpi-label"><span>${tr.connectedDevs}</span></div>
          <div class="kpi-value tabular">${t.online_count} <small style="font-size:12px; color:var(--muted);">/ ${t.total_devices}</small></div>
          <div class="kpi-meta">${t.blocked_count} ${tr.blockedWord} • ${t.throttled_count} ${tr.throttledWord}</div>
        </div>
        <div class="card">
          <div class="kpi-label"><span>${tr.quotaUsed}</span></div>
          <div class="kpi-value tabular">${Math.round(t.package_pct)}%</div>
          <div class="progress"><span style="width:${t.package_pct}%; background:${t.package_pct >= 85 ? 'var(--err)' : t.package_pct >= 65 ? 'var(--warn)' : 'var(--primary)'};"></span></div>
          <div class="kpi-meta ltr" style="margin-top:4px;">${t.total_month_gb.toFixed(1)} / ${t.package_gb} GB</div>
        </div>
      </div>

      <div class="grid-main">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">${tr.liveSpeedTitle}</h2>
              <p class="card-desc">${tr.activeAdapter}: ${esc(overview.adapter.label)}</p>
            </div>
            <div class="flex-row">
              <button id="btn-copy-summary" class="btn btn-ghost btn-sm">${tr.copySummary}</button>
              <button id="btn-speedtest" class="btn btn-primary btn-sm">${tr.runSpeedtest}</button>
            </div>
          </div>
          <div class="chart-box"><canvas id="live-speed-canvas"></canvas></div>
          <div class="flex-row" style="font-size:12px; color:var(--muted); margin-top:8px;">
            <span>${tr.downloadSeries}</span>
            <span>${tr.uploadSeries}</span>
          </div>
        </div>

        <div class="stack-md">
          <div class="card">
            <h2 class="card-title" style="margin-bottom:10px;">${tr.quickScenes}</h2>
            <div class="scenes-grid">
              ${sceneKeys.map(id => `
                <button data-scene="${id}" class="btn btn-sm ${s.active_scene === id ? (id === 'pause_all' ? 'btn-danger' : 'btn-primary') : 'btn-ghost'} ${id === 'pause_all' ? 'span-2' : ''}">${tr.scenes[id]}</button>
              `).join('')}
            </div>
            <p class="card-desc" style="margin-top:8px;">${tr.currentScene}: <strong>${tr.scenes[s.active_scene] || s.active_scene}</strong></p>
          </div>

          <div class="card">
            <h2 class="card-title" style="margin-bottom:8px;">${tr.quotaForecast}</h2>
            <div class="grid-form" style="gap:8px; margin-bottom:8px;">
              <div class="subtle"><div class="card-desc">${tr.daysLeft}</div><strong class="tabular">${t.days_left} ${tr.days}</strong></div>
              <div class="subtle"><div class="card-desc">${tr.dailyAllow}</div><strong class="ltr">${t.allowed_daily_gb} GB</strong></div>
            </div>
            <div style="font-size:12px; color:${t.projected_gb > t.package_gb ? 'var(--warn)' : 'var(--muted)'};">
              ${tr.projectedEnd}: <strong class="ltr">${t.projected_gb} GB</strong> (${t.daily_avg_gb} ${tr.perDay})
            </div>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2 class="card-title" style="margin-bottom:10px;">${tr.topConsumers}</h2>
          <div class="stack-md">
            ${(overview.top_consumers || []).map(d => {
              const share = t.total_month_gb > 0 ? (d.monthly_used_gb / t.total_month_gb) * 100 : 0;
              return `
                <div style="cursor:pointer;" data-open-device="${esc(d.id)}">
                  <div class="flex-row between" style="font-size:12px; margin-bottom:4px;">
                    <strong>${esc(d.name)}</strong>
                    <span class="ltr">${fmtGB(d.monthly_used_gb)} (${Math.round(share)}%)</span>
                  </div>
                  <div class="progress"><span style="width:${Math.max(3, share)}%; background:${share > 28 ? 'var(--warn)' : 'var(--chart-down)'};"></span></div>
                </div>
              `;
            }).join('')}
          </div>
        </div>

        <div class="card">
          <h2 class="card-title" style="margin-bottom:10px;">${tr.smartAdvisor}</h2>
          <div class="stack-sm">
            ${(overview.tips || []).map(tip => `<div class="subtle" style="font-size:12px;">${esc(tip.text)}</div>`).join('')}
          </div>
        </div>
      </div>
    `;
  }

  function renderDevices() {
    const tr = T();
    const filtered = devices.filter(d => {
      const q = searchQuery.trim().toLowerCase();
      if (q && !(`${d.name} ${d.hostname} ${d.ip} ${d.mac}`.toLowerCase().includes(q))) return false;
      if (deviceFilter === 'online') return d.online && !['blocked', 'paused', 'pending'].includes(d.status);
      if (deviceFilter === 'pending') return d.status === 'pending';
      if (deviceFilter === 'blocked') return ['blocked', 'paused'].includes(d.status);
      if (deviceFilter === 'throttled') return d.status === 'throttled' || d.down_limit > 0;
      return true;
    });

    return `
      <div class="card stack-md">
        <div class="flex-row">
          <input id="dev-search" class="input" style="flex:1; min-width:190px;" placeholder="${tr.searchPlaceholder}" value="${esc(searchQuery)}" />
          <button id="btn-add-dev" class="btn btn-primary btn-sm">${tr.addDevice}</button>
          <button id="btn-reset-all" class="btn btn-ghost btn-sm">${tr.resetAll}</button>
          <a href="/api/export/csv?lang=${lang}" class="btn btn-ghost btn-sm" style="text-decoration:none;">${tr.exportCsv}</a>
        </div>
        <div class="filter-strip">
          ${Object.entries(tr.filters).map(([id, lbl]) => `
            <button data-filter="${id}" class="btn btn-sm ${deviceFilter === id ? 'btn-primary' : 'btn-ghost'}">${lbl}</button>
          `).join('')}
        </div>
      </div>

      <!-- Bulk Group Policy Bar -->
      <div class="card">
        <div class="flex-row between" style="gap:10px;">
          <strong style="font-size:13px;">${tr.groupPolicyTitle}</strong>
          <div class="flex-row">
            <select id="gp-group" class="input" style="width:auto;">
              ${['kids', 'guest', 'family', 'gaming', 'iot'].map(g => `<option value="${g}">${tr.groups[g]}</option>`).join('')}
            </select>
            <input id="gp-down" type="number" min="0" step="0.5" placeholder="Mbps" class="input ltr" style="width:92px;" value="5" />
            <input id="gp-daily" type="number" min="0" step="0.5" placeholder="GB/d" class="input ltr" style="width:92px;" value="2" />
            <button id="btn-apply-group" class="btn btn-ghost btn-sm">${tr.applyGroup}</button>
          </div>
        </div>
      </div>

      <div class="card card-flush desktop-only">
        <table>
          <thead>
            <tr>
              <th>${tr.thDevice}</th><th>${tr.thAddr}</th><th>${tr.thStatus}</th><th>${tr.thSpeed}</th><th>${tr.thUsage}</th><th>${tr.thCtrl}</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.map(d => `
              <tr>
                <td><strong>${esc(d.name)}</strong><div class="card-desc">${tr.types[d.type] || d.type} • ${tr.groups[d.group] || d.group}</div></td>
                <td class="ltr mono" style="font-size:12px;">${esc(d.ip)}<div class="card-desc">${esc(d.conn)} • ${esc(d.mac)}</div></td>
                <td>${statusBadge(d)}</td>
                <td style="font-size:12px;"><div class="ltr">${d.down_mbps.toFixed(1)}↓ / ${d.up_mbps.toFixed(2)}↑ Mbps</div><div class="card-desc">${d.down_limit > 0 ? `${d.down_limit} Mbps` : tr.unlimited}</div></td>
                <td style="font-size:12px; min-width:150px;"><div class="ltr">${fmtGB(d.monthly_used_gb)} / ${tr.today} ${fmtGB(d.daily_used_gb)}</div>${d.monthly_limit_gb > 0 ? `<div class="progress" style="margin-top:4px;"><span style="width:${Math.min(100, (d.monthly_used_gb / d.monthly_limit_gb) * 100)}%; background:var(--primary);"></span></div>` : ''}</td>
                <td>
                  <div class="flex-row">
                    ${d.status === 'pending'
                      ? `<button class="btn btn-success btn-sm" data-action="approve" data-id="${esc(d.id)}">${tr.approve}</button><button class="btn btn-danger btn-sm" data-action="block" data-id="${esc(d.id)}">${tr.block}</button>`
                      : !d.protected
                        ? `<button class="btn btn-sm ${['blocked', 'paused'].includes(d.status) ? 'btn-success' : 'btn-danger'}" data-action="${['blocked', 'paused'].includes(d.status) ? 'unblock' : 'block'}" data-id="${esc(d.id)}">${['blocked', 'paused'].includes(d.status) ? tr.unblock : tr.pauseShort}</button>`
                        : ''
                    }
                    <button class="btn btn-ghost btn-sm" data-open-device="${esc(d.id)}">${tr.editLimit}</button>
                  </div>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>

      <div class="mobile-only stack-md">
        ${filtered.map(d => `
          <div class="card stack-sm">
            <div class="flex-row between">
              <div><strong>${esc(d.name)}</strong><div class="card-desc ltr mono">${esc(d.ip)} • ${esc(d.conn)}</div></div>
              ${statusBadge(d)}
            </div>
            <div class="subtle flex-row between" style="font-size:12px;">
              <span class="ltr">${d.down_mbps.toFixed(1)}↓ / ${d.down_limit || '∞'}M</span>
              <span class="ltr">${fmtGB(d.monthly_used_gb)}</span>
            </div>
            <div class="flex-row">
              ${!d.protected ? `<button class="btn btn-sm ${['blocked', 'paused'].includes(d.status) ? 'btn-success' : 'btn-danger'}" style="flex:1;" data-action="${['blocked', 'paused'].includes(d.status) ? 'unblock' : 'block'}" data-id="${esc(d.id)}">${['blocked', 'paused'].includes(d.status) ? tr.unblock : tr.pauseShort}</button>` : ''}
              <button class="btn btn-ghost btn-sm" style="flex:1;" data-open-device="${esc(d.id)}">${tr.editLimit}</button>
            </div>
          </div>
        `).join('')}
      </div>
    `;
  }

  function renderAnalytics() {
    const tr = T();
    if (!overview) return '';
    const s = overview.settings;
    const t = overview.totals;
    const groups = analytics ? Object.entries(analytics.groups || {}).sort((a, b) => b[1] - a[1]) : [];
    const tests = analytics ? (analytics.speed_tests || []) : [];

    return `
      <div class="card stack-md">
        <div class="card-head" style="margin:0;">
          <div>
            <h2 class="card-title">${tr.pkgTitle}</h2>
            <p class="card-desc">${tr.pkgDesc}</p>
          </div>
          <div class="flex-row">
            <a href="/api/export/csv?lang=${lang}" class="btn btn-ghost btn-sm" style="text-decoration:none;">${tr.exportCsv}</a>
            <a href="/api/backup" class="btn btn-ghost btn-sm" style="text-decoration:none;">${tr.backupJson}</a>
            <label class="btn btn-ghost btn-sm" style="cursor:pointer;">${tr.restoreJson}<input id="restore-file" type="file" accept=".json" class="hidden" /></label>
          </div>
        </div>
        <div class="grid-form grid-form-4">
          <div><label class="field-label">${tr.ispName}</label><input id="s-isp" class="input" value="${esc(s.isp_name)}" /></div>
          <div><label class="field-label">${tr.pkgGb}</label><input id="s-pkg" type="number" class="input ltr" value="${s.package_gb}" /></div>
          <div><label class="field-label">${tr.contractDown}</label><input id="s-down" type="number" class="input ltr" value="${s.contracted_down_mbps}" /></div>
          <div><label class="field-label">${tr.cycleDay}</label><input id="s-day" type="number" min="1" max="30" class="input ltr" value="${s.days_elapsed_in_cycle}" /></div>
        </div>
        <div class="flex-row between">
          <span class="card-desc">${tr.quotaUsed}: <strong class="ltr">${fmtGB(t.total_month_gb)}</strong> • ${tr.projectedEnd}: <strong class="ltr">${t.projected_gb} GB</strong></span>
          <button id="btn-save-pkg" class="btn btn-primary btn-sm">${tr.savePkg}</button>
        </div>
      </div>

      <div class="card stack-md">
        <div>
          <h2 class="card-title">${tr.dailyTrendTitle}</h2>
          <p class="card-desc">${tr.dailyTrendDesc} (<span class="ltr">${(s.package_gb / (s.days_in_cycle || 30)).toFixed(1)} GB</span>)</p>
        </div>
        <div class="chart-box"><canvas id="daily-usage-canvas"></canvas></div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <h2 class="card-title">${tr.groupDist}</h2>
          ${groups.map(([g, gb]) => `
            <div>
              <div class="flex-row between" style="font-size:12px; margin-bottom:4px;"><strong>${tr.groups[g] || g}</strong><span class="ltr">${fmtGB(gb)}</span></div>
              <div class="progress"><span style="width:${t.total_month_gb > 0 ? Math.max(4, (gb / t.total_month_gb) * 100) : 0}%; background:var(--chart-down);"></span></div>
            </div>
          `).join('')}
        </div>

        <div class="card stack-md">
          <h2 class="card-title">${tr.speedHistory}</h2>
          <table>
            <thead><tr><th>${tr.time}</th><th>${tr.dl}</th><th>${tr.ul}</th><th>Ping</th></tr></thead>
            <tbody>
              ${tests.slice(0, 6).map(x => `
                <tr><td style="font-size:12px; color:var(--muted);" class="ltr">${esc(x.time_label)}</td><td class="ltr"><strong>${x.down_mbps} Mbps</strong></td><td class="ltr">${x.up_mbps} Mbps</td><td class="ltr">${x.ping_ms} ms</td></tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderSchedules() {
    const tr = T();
    const s = overview ? overview.settings : {};
    return `
      <div class="card stack-md">
        <div class="card-head" style="margin:0;">
          <div>
            <h2 class="card-title">${tr.schedTitle}</h2>
            <p class="card-desc">${tr.schedDesc}</p>
          </div>
          <button id="btn-new-sch" class="btn btn-primary btn-sm">${tr.addSched}</button>
        </div>
        <div class="stack-sm">
          ${schedules.map(sch => `
            <div class="subtle flex-row between">
              <div>
                <strong>${esc(sch.name)}</strong>
                <span class="badge ${sch.action === 'disconnect' ? 'badge-err' : 'badge-warn'}">${sch.action === 'disconnect' ? tr.fullCut : `${tr.capPrefix} ${sch.limit_mbps}M`}</span>
                <div class="card-desc">${tr.target}: ${tr.groups[sch.target_id] || esc(sch.target_id)} • <span class="ltr">${esc(sch.start_hm)} → ${esc(sch.end_hm)}</span></div>
              </div>
              <div class="flex-row">
                <button class="switch" role="switch" aria-checked="${sch.enabled}" data-toggle-sch="${esc(sch.id)}"></button>
                <button class="btn btn-ghost btn-sm" data-del-sch="${esc(sch.id)}">${tr.delete}</button>
              </div>
            </div>
          `).join('')}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <h2 class="card-title">${tr.secPolicies}</h2>
          ${[
            ['quarantine_new_devices', tr.pQuarantine],
            ['notify_new_device', tr.pNewAlert],
            ['notify_quota_80', tr.pQuota80]
          ].map(([k, pair]) => `
            <div class="flex-row between" style="padding:8px 0; border-bottom:1px solid var(--border);">
              <div><div style="font-size:13px; font-weight:600;">${pair[0]}</div><div class="card-desc">${pair[1]}</div></div>
              <button class="switch" role="switch" aria-checked="${Boolean(s[k])}" data-toggle-set="${k}"></button>
            </div>
          `).join('')}
        </div>

        <div class="card stack-md">
          <h2 class="card-title">${tr.changePassTitle}</h2>
          <form id="pw-form" class="stack-sm">
            <div><label class="field-label">${tr.curPass}</label><input id="pw-cur" type="password" class="input" required /></div>
            <div><label class="field-label">${tr.newPass}</label><input id="pw-new" type="password" class="input" required minlength="6" /></div>
            <div><label class="field-label">${tr.autoLockMin}</label><input id="pw-mins" type="number" min="1" max="120" class="input ltr" value="${s.auto_lock_minutes || 15}" /></div>
            <button type="submit" class="btn btn-primary btn-sm">${tr.saveSecurity}</button>
          </form>
        </div>
      </div>

      <div class="card stack-md">
        <div class="card-head" style="margin:0;">
          <h2 class="card-title">${tr.sessionsTitle} (${sessions.length})</h2>
          <button id="btn-revoke-sessions" class="btn btn-danger btn-sm">${tr.revokeOthers}</button>
        </div>
        <div class="stack-sm">
          ${sessions.map(ss => `
            <div class="subtle flex-row between" style="font-size:12px;">
              <div>
                <strong class="ltr mono">${esc(ss.client_ip)}</strong>
                ${ss.current ? `<span class="badge badge-ok">${tr.currentSession}</span>` : ''}
                <div class="card-desc ltr">${tr.lastActive}: ${esc(ss.last_active)}</div>
              </div>
              <span class="card-desc ltr mono">#${esc(ss.id)}</span>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }

  function renderRouter() {
    const tr = T();
    const s = overview ? overview.settings : {};
    return `
      <div class="card stack-md">
        <div class="card-head" style="margin:0;">
          <div>
            <h2 class="card-title">${tr.routerTitle}</h2>
            <p class="card-desc">${tr.routerDesc}</p>
          </div>
          <span class="badge badge-info">${esc(s.router_adapter || 'demo')}</span>
        </div>
        <div class="grid-form grid-form-3">
          <div>
            <label class="field-label">${tr.adapterLabel}</label>
            <select id="r-adapter" class="input">
              <option value="demo" ${s.router_adapter === 'demo' ? 'selected' : ''}>Demo Simulation</option>
              <option value="lan_scan" ${s.router_adapter === 'lan_scan' ? 'selected' : ''}>LAN Scan (ARP Read-only)</option>
              <option value="openwrt" ${s.router_adapter === 'openwrt' ? 'selected' : ''}>OpenWrt (ubus API)</option>
              <option value="mikrotik" ${s.router_adapter === 'mikrotik' ? 'selected' : ''}>MikroTik (RouterOS REST v7)</option>
              <option value="we_huawei" ${s.router_adapter === 'we_huawei' ? 'selected' : ''}>WE / Huawei (DG8045 / HG630)</option>
              <option value="zte" ${s.router_adapter === 'zte' ? 'selected' : ''}>ZTE (ZXHN H168N)</option>
              <option value="tplink" ${s.router_adapter === 'tplink' ? 'selected' : ''}>TP-Link (Archer / TD-W)</option>
            </select>
          </div>
          <div><label class="field-label">Gateway IP</label><input id="r-gw" class="input ltr mono" value="${esc(s.gateway_ip)}" /></div>
          <div>
            <label class="field-label">${tr.dnsProfileLabel}</label>
            <select id="r-dns-prof" class="input">
              ${Object.entries(tr.dnsProfiles).map(([k, v]) => `<option value="${k}" ${s.dns_profile === k ? 'selected' : ''}>${v}</option>`).join('')}
            </select>
          </div>
          <div><label class="field-label">${tr.dnsCustomLabel}</label><input id="r-dns" class="input ltr mono" value="${esc(s.dns_server)}" /></div>
          <div><label class="field-label">${tr.guestSsid}</label><input id="r-gssid" class="input ltr" value="${esc(s.guest_ssid || 'Home_Guests')}" /></div>
          <div><label class="field-label">${tr.guestPass}</label><input id="r-gpass" type="${showGuestPass ? 'text' : 'password'}" class="input ltr" value="${esc(s.guest_wifi_password || '')}" /></div>
        </div>
        <div class="flex-row between">
          <div class="flex-row">
            <button id="btn-reboot" class="btn btn-danger btn-sm">${tr.rebootRouter}</button>
            <button id="btn-toggle-gpass" class="btn btn-ghost btn-sm">${showGuestPass ? tr.hidePass : tr.showPass}</button>
            <button id="btn-copy-guest" class="btn btn-ghost btn-sm">${tr.copyGuest}</button>
          </div>
          <button id="btn-save-router" class="btn btn-primary btn-sm">${tr.saveSettings}</button>
        </div>
      </div>

      <!-- Network Diagnostics -->
      <div class="card stack-md">
        <div class="card-head" style="margin:0;">
          <div>
            <h2 class="card-title">${tr.diagTitle}</h2>
            <p class="card-desc">${tr.diagDesc}</p>
          </div>
          <button id="btn-run-diag" class="btn btn-primary btn-sm">${tr.runDiag}</button>
        </div>
        ${diagnostics ? `
          <div class="grid-form grid-form-3">
            ${diagnostics.checks.map(c => `
              <div class="subtle flex-row between" style="font-size:12px;">
                <div><strong class="ltr mono">${esc(c.target)}</strong><div class="card-desc">${esc(c.role.toUpperCase())}</div></div>
                <span class="badge ${c.reachable ? 'badge-ok' : 'badge-err'} ltr">${c.reachable ? `${c.latency_ms ?? '?'} ms` : tr.unreachable}</span>
              </div>
            `).join('')}
          </div>
        ` : `<div class="card-desc">${tr.diagDesc}</div>`}
      </div>

      <div class="grid-2">
        <div class="card stack-md">
          <div class="card-head" style="margin:0;"><h2 class="card-title">${tr.alertsTitle}</h2><button id="btn-read-alerts" class="btn btn-ghost btn-sm">${tr.markAllRead}</button></div>
          <div class="scroll-list">
            ${alerts.map(a => `
              <div class="subtle" style="opacity:${a.read ? 0.65 : 1}; font-size:12px;">
                <div class="flex-row between"><strong style="color:${a.severity === 'error' ? 'var(--err)' : a.severity === 'warning' ? 'var(--warn)' : 'var(--primary)'};">${esc(a.title)}</strong><span class="card-desc ltr">${esc(a.time_label)}</span></div>
                <div class="card-desc">${esc(a.detail)}</div>
              </div>
            `).join('')}
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-head" style="margin:0;">
            <h2 class="card-title">${tr.logsTitle}</h2>
            <select id="log-filter" class="input" style="width:auto; padding:5px 8px; font-size:12px;">
              <option value="all" ${logFilter === 'all' ? 'selected' : ''}>${tr.logAll}</option>
              <option value="security" ${logFilter === 'security' ? 'selected' : ''}>${tr.logSec}</option>
              <option value="quota" ${logFilter === 'quota' ? 'selected' : ''}>${tr.logQuota}</option>
              <option value="schedule" ${logFilter === 'schedule' ? 'selected' : ''}>${tr.logSched}</option>
              <option value="speed" ${logFilter === 'speed' ? 'selected' : ''}>${tr.logSpeed}</option>
            </select>
          </div>
          <div class="scroll-list">
            ${logs.map(l => `
              <div class="subtle flex-row between" style="font-size:12px;">
                <div><strong>${esc(l.action)}</strong><div class="card-desc">${esc(l.actor)} • ${esc(l.target)}</div></div>
                <span class="card-desc ltr">${esc(l.time_label)}</span>
              </div>
            `).join('')}
          </div>
        </div>
      </div>
    `;
  }

  function renderDrawer() {
    if (!selectedDeviceId) return '';
    const tr = T();
    const d = devices.find(x => x.id === selectedDeviceId);
    if (!d) return '';
    return `
      <div class="backdrop drawer" id="dr-bg">
        <div class="drawer-panel">
          <div class="flex-row between" style="border-bottom:1px solid var(--border); padding-bottom:10px;">
            <div>
              <strong style="font-size:15px;">${esc(d.name)}</strong>
              <div class="card-desc ltr mono">${esc(d.ip)} • ${esc(d.mac)}</div>
            </div>
            <button id="dr-close" class="btn btn-ghost btn-sm">${tr.close}</button>
          </div>

          <div class="flex-row">
            <button id="btn-copy-mac" class="btn btn-ghost btn-sm" data-mac="${esc(d.mac)}">${tr.copyMac}</button>
            <button id="btn-wol" class="btn btn-ghost btn-sm" data-id="${esc(d.id)}">${tr.wolBtn}</button>
          </div>

          ${!d.protected ? `
            <div class="subtle stack-sm">
              <strong style="font-size:12px;">${tr.quickCut}</strong>
              <div class="flex-row">
                ${['blocked', 'paused', 'pending'].includes(d.status)
                  ? `<button class="btn btn-success btn-sm" style="flex:1;" data-action="unblock" data-id="${esc(d.id)}">${tr.reconnect}</button>`
                  : `
                    <button class="btn btn-warn btn-sm" style="flex:1;" data-action="pause15m" data-id="${esc(d.id)}">${tr.pause15}</button>
                    <button class="btn btn-warn btn-sm" style="flex:1;" data-action="pause1h" data-id="${esc(d.id)}">${tr.pause1h}</button>
                    <button class="btn btn-danger btn-sm" style="flex:1;" data-action="block" data-id="${esc(d.id)}">${tr.block}</button>
                  `}
              </div>
            </div>
          ` : `<div class="badge badge-info">${tr.adminProtected}</div>`}

          <form id="dev-form" class="stack-md">
            <div class="grid-form">
              <div><label class="field-label">${tr.devName}</label><input name="name" class="input" value="${esc(d.name)}" /></div>
              <div>
                <label class="field-label">${tr.groupLabel}</label>
                <select name="group" class="input">
                  ${Object.entries(tr.groups).map(([k, v]) => `<option value="${k}" ${d.group === k ? 'selected' : ''}>${v}</option>`).join('')}
                </select>
              </div>
              <div><label class="field-label">${tr.dlLimit}</label><input name="down_limit" type="number" step="0.5" min="0" class="input ltr" value="${d.down_limit}" /></div>
              <div><label class="field-label">${tr.ulLimit}</label><input name="up_limit" type="number" step="0.5" min="0" class="input ltr" value="${d.up_limit}" /></div>
              <div><label class="field-label">${tr.dailyLimit}</label><input name="daily_limit_gb" type="number" step="0.5" min="0" class="input ltr" value="${d.daily_limit_gb}" /></div>
              <div><label class="field-label">${tr.monthlyLimit}</label><input name="monthly_limit_gb" type="number" step="1" min="0" class="input ltr" value="${d.monthly_limit_gb}" /></div>
            </div>
            <div>
              <label class="field-label">${tr.onQuota}</label>
              <select name="auto_action" class="input">
                ${Object.entries(tr.actions).map(([k, v]) => `<option value="${k}" ${d.auto_action === k ? 'selected' : ''}>${v}</option>`).join('')}
              </select>
            </div>
            <div class="flex-row between" style="font-size:12px;">
              <label><input type="checkbox" name="vip" ${d.vip ? 'checked' : ''} /> ${tr.vipLabel}</label>
              <label><input type="checkbox" name="protected" ${d.protected ? 'checked' : ''} /> ${tr.protLabel}</label>
            </div>
            <div class="flex-row">
              <button type="submit" class="btn btn-primary btn-sm" style="flex:1;">${tr.saveChanges}</button>
              <button type="button" class="btn btn-ghost btn-sm" data-action="reset_usage" data-id="${esc(d.id)}">${tr.resetUsage}</button>
              ${!d.protected ? `<button type="button" class="btn btn-danger btn-sm" id="btn-del-dev" data-id="${esc(d.id)}">${tr.deleteDevice}</button>` : ''}
            </div>
          </form>

          <div class="subtle stack-sm">
            <strong style="font-size:12px;">${tr.devLogTitle}</strong>
            ${deviceLogs.length ? deviceLogs.map(l => `
              <div style="font-size:12px; display:flex; justify-content:space-between; gap:8px;">
                <span>${esc(l.action)}</span><span class="card-desc ltr">${esc(l.time_label)}</span>
              </div>
            `).join('') : `<div class="card-desc">${tr.noLogs}</div>`}
          </div>
        </div>
      </div>
    `;
  }

  function renderAddDeviceModal() {
    if (!showAddDeviceModal) return '';
    const tr = T();
    return `
      <div class="backdrop modal" id="add-dev-bg">
        <div class="modal-panel">
          <div class="flex-row between"><strong>${tr.addDeviceTitle}</strong><button id="add-dev-close" class="btn btn-ghost btn-sm">${tr.close}</button></div>
          <form id="add-dev-form" class="stack-sm">
            <div><label class="field-label">${tr.devName}</label><input name="name" class="input" required /></div>
            <div class="grid-form">
              <div><label class="field-label">IP</label><input name="ip" class="input ltr mono" placeholder="192.168.1.99" required /></div>
              <div><label class="field-label">MAC</label><input name="mac" class="input ltr mono" placeholder="AA:BB:CC:DD:EE:FF" required /></div>
              <div><label class="field-label">${tr.devType}</label><select name="type" class="input">${Object.entries(tr.types).map(([k, v]) => `<option value="${k}">${v}</option>`).join('')}</select></div>
              <div><label class="field-label">${tr.groupLabel}</label><select name="group" class="input">${Object.entries(tr.groups).map(([k, v]) => `<option value="${k}">${v}</option>`).join('')}</select></div>
              <div><label class="field-label">${tr.dlLimit}</label><input name="down_limit" type="number" step="0.5" min="0" value="5" class="input ltr" /></div>
              <div><label class="field-label">${tr.dailyLimit}</label><input name="daily_limit_gb" type="number" step="0.5" min="0" value="2" class="input ltr" /></div>
            </div>
            <button type="submit" class="btn btn-primary btn-sm">${tr.save}</button>
          </form>
        </div>
      </div>
    `;
  }

  function renderScheduleModal() {
    if (!showScheduleModal) return '';
    const tr = T();
    return `
      <div class="backdrop modal" id="sch-bg">
        <div class="modal-panel">
          <div class="flex-row between"><strong>${tr.addSched}</strong><button id="sch-close" class="btn btn-ghost btn-sm">${tr.close}</button></div>
          <form id="sch-form" class="stack-sm">
            <div><label class="field-label">${tr.devName}</label><input name="name" class="input" required /></div>
            <div class="grid-form">
              <div><label class="field-label">${tr.groupLabel}</label><select name="target_id" class="input"><option value="kids">${tr.groups.kids}</option><option value="guest">${tr.groups.guest}</option><option value="family">${tr.groups.family}</option></select></div>
              <div><label class="field-label">${tr.action}</label><select name="action" class="input"><option value="disconnect">${tr.fullCut}</option><option value="throttle">${tr.capPrefix} 2 Mbps</option></select></div>
              <div><label class="field-label">${tr.from}</label><input name="start_hm" type="time" value="23:00" class="input ltr" /></div>
              <div><label class="field-label">${tr.to}</label><input name="end_hm" type="time" value="07:00" class="input ltr" /></div>
            </div>
            <button type="submit" class="btn btn-primary btn-sm">${tr.save}</button>
          </form>
        </div>
      </div>
    `;
  }

  function render() {
    const tr = T();
    const app = document.getElementById('app');
    if (!auth.authenticated) {
      app.innerHTML = renderAuth();
      bindAuth();
      return;
    }

    const navKeys = ['overview', 'devices', 'analytics', 'schedules', 'router'];
    const title = tr.nav[activeTab] || tr.nav.overview;
    const body =
      activeTab === 'overview' ? renderOverview() :
      activeTab === 'devices' ? renderDevices() :
      activeTab === 'analytics' ? renderAnalytics() :
      activeTab === 'schedules' ? renderSchedules() :
      renderRouter();

    app.innerHTML = `
      <div class="app-shell">
        <aside class="sidebar">
          <div class="brand">
            <div class="brand-icon">🛡</div>
            <div><div class="brand-title">${tr.brand}</div><div class="brand-sub">${tr.brandSub}</div></div>
          </div>
          <nav class="nav-list">
            ${navKeys.map(id => `<button class="nav-btn ${activeTab === id ? 'active' : ''}" data-tab="${id}"><span class="nav-label">${tr.nav[id]}</span></button>`).join('')}
          </nav>
          <div class="subtle stack-sm" style="font-size:12px;">
            <div class="flex-row between"><span class="card-desc">${tr.adapterLabel}</span><span class="badge badge-info">${esc(overview ? overview.adapter.name : auth.adapter)}</span></div>
            <button id="btn-logout-side" class="btn btn-ghost btn-sm btn-full">${tr.logoutSide}</button>
          </div>
        </aside>

        <div class="main-col">
          <header class="topbar">
            <div><h1 class="topbar-title">${title}</h1><div class="topbar-sub">${tr.topbarSub}</div></div>
            <div class="topbar-actions">
              <button id="btn-lang" class="btn btn-ghost btn-sm">${tr.langSwitch}</button>
              <button id="btn-theme" class="btn btn-ghost btn-sm">${theme === 'dark' ? tr.themeLight : tr.themeDark}</button>
              <button id="btn-logout-top" class="btn btn-ghost btn-sm">${tr.lock}</button>
            </div>
          </header>
          <div class="mobile-tabs">
            ${navKeys.map(id => `<button class="btn btn-sm ${activeTab === id ? 'btn-primary' : 'btn-ghost'}" data-tab="${id}">${tr.nav[id]}</button>`).join('')}
          </div>
          <main class="content">
            ${serverOffline ? `<div class="card" style="border-color:var(--err); color:var(--err); font-size:13px; font-weight:600;">${tr.offlineBanner}</div>` : ''}
            ${body}
          </main>
        </div>
      </div>
      ${renderDrawer()}
      ${renderAddDeviceModal()}
      ${renderScheduleModal()}
    `;

    bindEvents();
    if (activeTab === 'overview') drawSpeedChart();
    if (activeTab === 'analytics') drawDailyChart();
  }

  function bindAuth() {
    const langBtn = document.getElementById('auth-lang-btn');
    if (langBtn) langBtn.addEventListener('click', toggleLanguage);
    const form = document.getElementById('auth-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('auth-err');
      const pw = document.getElementById('auth-pass').value;
      const pw2 = document.getElementById('auth-pass2');
      if (pw2 && pw !== pw2.value) {
        err.textContent = T().passMismatch;
        err.classList.remove('hidden');
        return;
      }
      try {
        await api(auth.configured ? '/api/auth/login' : '/api/auth/setup', {
          method: 'POST', body: JSON.stringify({ password: pw })
        });
        auth.configured = true;
        auth.authenticated = true;
        await refreshAll();
        render();
        toast(T().welcomeAdmin, 'success');
      } catch (ex) {
        err.textContent = ex.message;
        err.classList.remove('hidden');
      }
    });
  }

  function bindEvents() {
    const tr = T();
    document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));
    document.querySelectorAll('[data-filter]').forEach(b => b.addEventListener('click', () => { deviceFilter = b.dataset.filter; render(); }));
    document.querySelectorAll('[data-open-device]').forEach(b => b.addEventListener('click', () => openDevice(b.dataset.openDevice)));

    const pendingBtn = document.getElementById('btn-go-pending');
    if (pendingBtn) pendingBtn.addEventListener('click', () => { deviceFilter = 'pending'; switchTab('devices'); });

    const langBtn = document.getElementById('btn-lang');
    if (langBtn) langBtn.addEventListener('click', toggleLanguage);

    const themeBtn = document.getElementById('btn-theme');
    if (themeBtn) themeBtn.addEventListener('click', () => {
      theme = theme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('ng_theme', theme);
      applyLocaleTheme();
      render();
    });

    ['btn-logout-side', 'btn-logout-top'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('click', async () => {
        try { await api('/api/auth/logout', { method: 'POST' }); } catch (e) {}
        auth.authenticated = false; selectedDeviceId = null; render();
      });
    });

    const copySum = document.getElementById('btn-copy-summary');
    if (copySum && overview) copySum.addEventListener('click', async () => {
      const t = overview.totals;
      const txt = `NetGuard | ${t.online_count}/${t.total_devices} online | ${overview.live.down}↓/${overview.live.up}↑ Mbps | Quota: ${t.total_month_gb}/${t.package_gb} GB (${Math.round(t.package_pct)}%) | ${t.days_left} days left`;
      try { await navigator.clipboard.writeText(txt); toast(tr.copiedSummary, 'success'); } catch (e) { toast(txt, 'info'); }
    });

    document.querySelectorAll('[data-scene]').forEach(btn => btn.addEventListener('click', async () => {
      await api('/api/scenes', { method: 'POST', body: JSON.stringify({ scene: btn.dataset.scene }) });
      await refreshAll(); render(); toast(tr.sceneOk, 'success');
    }));

    document.querySelectorAll('[data-action]').forEach(btn => btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      try {
        const res = await api(`/api/devices/${encodeURIComponent(btn.dataset.id)}/action`, {
          method: 'POST', body: JSON.stringify({ action: btn.dataset.action })
        });
        await refreshAll(); render(); toast(res.message || tr.savedOk, 'success');
      } catch (ex) { toast(ex.message, 'error'); }
    }));

    const st = document.getElementById('btn-speedtest');
    if (st) st.addEventListener('click', async () => {
      st.disabled = true; st.textContent = tr.testing;
      try {
        const r = await api('/api/speedtest', { method: 'POST' });
        await refreshAll(); render();
        toast(`${r.down_mbps}↓ / ${r.up_mbps}↑ Mbps • Ping ${r.ping_ms}ms`, 'success');
      } catch (ex) { toast(ex.message, 'error'); st.disabled = false; }
    });

    const srch = document.getElementById('dev-search');
    if (srch) srch.addEventListener('input', () => {
      searchQuery = srch.value; render();
      const nf = document.getElementById('dev-search');
      if (nf) { nf.focus(); nf.setSelectionRange(searchQuery.length, searchQuery.length); }
    });

    const addDevBtn = document.getElementById('btn-add-dev');
    if (addDevBtn) addDevBtn.addEventListener('click', () => { showAddDeviceModal = true; render(); });
    const addDevClose = document.getElementById('add-dev-close');
    if (addDevClose) addDevClose.addEventListener('click', () => { showAddDeviceModal = false; render(); });
    const addDevForm = document.getElementById('add-dev-form');
    if (addDevForm) addDevForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(addDevForm);
      try {
        await api('/api/devices', {
          method: 'POST', body: JSON.stringify({
            name: fd.get('name'), ip: fd.get('ip'), mac: fd.get('mac'),
            type: fd.get('type'), group: fd.get('group'),
            down_limit: Number(fd.get('down_limit') || 0),
            daily_limit_gb: Number(fd.get('daily_limit_gb') || 0)
          })
        });
        showAddDeviceModal = false; await refreshAll(); render(); toast(tr.savedOk, 'success');
      } catch (ex) { toast(ex.message, 'error'); }
    });

    const applyGrp = document.getElementById('btn-apply-group');
    if (applyGrp) applyGrp.addEventListener('click', async () => {
      const grp = document.getElementById('gp-group').value;
      const dl = Number(document.getElementById('gp-down').value || 0);
      const daily = Number(document.getElementById('gp-daily').value || 0);
      try {
        const res = await api(`/api/groups/${encodeURIComponent(grp)}/policy`, {
          method: 'POST', body: JSON.stringify({ down_limit: dl, daily_limit_gb: daily })
        });
        await refreshAll(); render(); toast(tr.groupApplied(res.affected), 'success');
      } catch (ex) { toast(ex.message, 'error'); }
    });

    const rstAll = document.getElementById('btn-reset-all');
    if (rstAll) rstAll.addEventListener('click', async () => {
      if (!confirm(tr.confirmResetAll)) return;
      await api('/api/devices/reset-usage', { method: 'POST' });
      await refreshAll(); render(); toast(tr.savedOk, 'success');
    });

    const savePkg = document.getElementById('btn-save-pkg');
    if (savePkg) savePkg.addEventListener('click', async () => {
      await api('/api/settings', {
        method: 'PUT', body: JSON.stringify({
          isp_name: document.getElementById('s-isp').value,
          package_gb: Number(document.getElementById('s-pkg').value),
          contracted_down_mbps: Number(document.getElementById('s-down').value),
          days_elapsed_in_cycle: Number(document.getElementById('s-day').value)
        })
      });
      await refreshAll(); render(); toast(tr.savedOk, 'success');
    });

    const restoreInp = document.getElementById('restore-file');
    if (restoreInp) restoreInp.addEventListener('change', async () => {
      const f = restoreInp.files && restoreInp.files[0];
      if (!f) return;
      try {
        const data = JSON.parse(await f.text());
        await api('/api/restore', { method: 'POST', body: JSON.stringify(data) });
        await refreshAll(); render(); toast(tr.restoreOk, 'success');
      } catch (ex) { toast(ex.message, 'error'); }
    });

    const saveRouter = document.getElementById('btn-save-router');
    if (saveRouter) saveRouter.addEventListener('click', async () => {
      try {
        await api('/api/settings', {
          method: 'PUT', body: JSON.stringify({
            router_adapter: document.getElementById('r-adapter').value,
            gateway_ip: document.getElementById('r-gw').value.trim(),
            dns_profile: document.getElementById('r-dns-prof').value,
            dns_server: document.getElementById('r-dns').value.trim(),
            guest_ssid: document.getElementById('r-gssid').value.trim(),
            guest_wifi_password: document.getElementById('r-gpass').value
          })
        });
        await refreshAll(); render(); toast(tr.savedOk, 'success');
      } catch (ex) { toast(ex.message, 'error'); }
    });

    const togGpass = document.getElementById('btn-toggle-gpass');
    if (togGpass) togGpass.addEventListener('click', () => { showGuestPass = !showGuestPass; render(); });
    const copyG = document.getElementById('btn-copy-guest');
    if (copyG && overview) copyG.addEventListener('click', async () => {
      const txt = `Wi-Fi: ${overview.settings.guest_ssid || 'Home_Guests'} | Pass: ${overview.settings.guest_wifi_password || '(none)'}`;
      try { await navigator.clipboard.writeText(txt); toast(tr.copied, 'success'); } catch (e) { toast(txt, 'info'); }
    });

    const runDiag = document.getElementById('btn-run-diag');
    if (runDiag) runDiag.addEventListener('click', async () => {
      runDiag.disabled = true;
      try { diagnostics = await api('/api/diagnostics'); render(); } catch (ex) { toast(ex.message, 'error'); runDiag.disabled = false; }
    });

    const reboot = document.getElementById('btn-reboot');
    if (reboot) reboot.addEventListener('click', async () => {
      if (!confirm(tr.confirmReboot)) return;
      try { const r = await api('/api/router/reboot', { method: 'POST' }); toast(r.message, 'warning'); } catch (ex) { toast(ex.message, 'error'); }
    });

    const readAlerts = document.getElementById('btn-read-alerts');
    if (readAlerts) readAlerts.addEventListener('click', async () => {
      await api('/api/alerts/read-all', { method: 'POST' }); await refreshAll(); render();
    });

    const logSel = document.getElementById('log-filter');
    if (logSel) logSel.addEventListener('change', async () => { logFilter = logSel.value; await refreshAll(); render(); });

    const revSess = document.getElementById('btn-revoke-sessions');
    if (revSess) revSess.addEventListener('click', async () => {
      await api('/api/auth/sessions/revoke-others', { method: 'POST' });
      await refreshAll(); render(); toast(tr.savedOk, 'success');
    });

    document.querySelectorAll('[data-toggle-set]').forEach(sw => sw.addEventListener('click', async () => {
      const k = sw.dataset.toggleSet;
      const cur = Boolean(overview && overview.settings[k]);
      await api('/api/settings', { method: 'PUT', body: JSON.stringify({ [k]: !cur }) });
      await refreshAll(); render();
    }));

    document.querySelectorAll('[data-toggle-sch]').forEach(sw => sw.addEventListener('click', async () => {
      const s = schedules.find(x => x.id === sw.dataset.toggleSch);
      if (!s) return;
      await api(`/api/schedules/${encodeURIComponent(s.id)}`, { method: 'PUT', body: JSON.stringify({ enabled: !s.enabled }) });
      await refreshAll(); render();
    }));
    document.querySelectorAll('[data-del-sch]').forEach(btn => btn.addEventListener('click', async () => {
      await api(`/api/schedules/${encodeURIComponent(btn.dataset.delSch)}`, { method: 'DELETE' });
      await refreshAll(); render(); toast(tr.savedOk, 'info');
    }));

    const newSch = document.getElementById('btn-new-sch');
    if (newSch) newSch.addEventListener('click', () => { showScheduleModal = true; render(); });
    const schClose = document.getElementById('sch-close');
    if (schClose) schClose.addEventListener('click', () => { showScheduleModal = false; render(); });
    const schForm = document.getElementById('sch-form');
    if (schForm) schForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(schForm);
      const action = String(fd.get('action'));
      await api('/api/schedules', {
        method: 'POST', body: JSON.stringify({
          name: fd.get('name'), target_type: 'group', target_id: fd.get('target_id'),
          action, limit_mbps: action === 'throttle' ? 2 : 0,
          start_hm: fd.get('start_hm'), end_hm: fd.get('end_hm'), days: 'daily'
        })
      });
      showScheduleModal = false; await refreshAll(); render(); toast(tr.savedOk, 'success');
    });

    const pwForm = document.getElementById('pw-form');
    if (pwForm) pwForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/settings', { method: 'PUT', body: JSON.stringify({ auto_lock_minutes: Number(document.getElementById('pw-mins').value) }) });
        await api('/api/auth/password', {
          method: 'POST', body: JSON.stringify({
            current_password: document.getElementById('pw-cur').value,
            new_password: document.getElementById('pw-new').value
          })
        });
        toast(tr.savedOk, 'success'); pwForm.reset();
      } catch (ex) { toast(ex.message, 'error'); }
    });

    // Drawer actions
    const drBg = document.getElementById('dr-bg');
    if (drBg) drBg.addEventListener('click', (e) => { if (e.target === drBg) { selectedDeviceId = null; render(); } });
    const drClose = document.getElementById('dr-close');
    if (drClose) drClose.addEventListener('click', () => { selectedDeviceId = null; render(); });

    const copyMac = document.getElementById('btn-copy-mac');
    if (copyMac) copyMac.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(copyMac.dataset.mac); toast(tr.copied, 'success'); } catch (e) { toast(copyMac.dataset.mac, 'info'); }
    });
    const wolBtn = document.getElementById('btn-wol');
    if (wolBtn) wolBtn.addEventListener('click', async () => {
      try { const r = await api(`/api/devices/${encodeURIComponent(wolBtn.dataset.id)}/wol`, { method: 'POST' }); toast(r.message, 'success'); } catch (ex) { toast(ex.message, 'error'); }
    });
    const delDev = document.getElementById('btn-del-dev');
    if (delDev) delDev.addEventListener('click', async () => {
      if (!confirm(tr.confirmDelDev)) return;
      try {
        await api(`/api/devices/${encodeURIComponent(delDev.dataset.id)}`, { method: 'DELETE' });
        selectedDeviceId = null; await refreshAll(); render(); toast(tr.savedOk, 'info');
      } catch (ex) { toast(ex.message, 'error'); }
    });

    const devForm = document.getElementById('dev-form');
    if (devForm && selectedDeviceId) devForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(devForm);
      await api(`/api/devices/${encodeURIComponent(selectedDeviceId)}`, {
        method: 'PUT', body: JSON.stringify({
          name: fd.get('name'), group: fd.get('group'),
          down_limit: Number(fd.get('down_limit') || 0), up_limit: Number(fd.get('up_limit') || 0),
          daily_limit_gb: Number(fd.get('daily_limit_gb') || 0), monthly_limit_gb: Number(fd.get('monthly_limit_gb') || 0),
          auto_action: fd.get('auto_action'), vip: fd.get('vip') === 'on', protected: fd.get('protected') === 'on'
        })
      });
      selectedDeviceId = null; await refreshAll(); render(); toast(tr.savedOk, 'success');
    });
  }

  setInterval(async () => {
    if (!auth.authenticated || activeTab !== 'overview' || selectedDeviceId || showScheduleModal || showAddDeviceModal) return;
    try {
      overview = await api('/api/overview');
      const dn = document.getElementById('ov-down');
      const up = document.getElementById('ov-up');
      const pg = document.getElementById('ov-ping');
      if (dn && overview.live) dn.textContent = Number(overview.live.down).toFixed(1);
      if (up && overview.live) up.textContent = Number(overview.live.up).toFixed(2);
      if (pg && overview.live) pg.textContent = overview.live.ping;
      drawSpeedChart();
    } catch (e) {}
  }, 3000);

  window.addEventListener('resize', () => {
    if (activeTab === 'overview') drawSpeedChart();
    if (activeTab === 'analytics') drawDailyChart();
  });
  boot();
})();
