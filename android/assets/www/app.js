(() => {
  const N = window.NetGuardNative || null;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const I18N = {
    ar: {
      brand: 'حارس الشبكة', brandSub: 'قفل التطبيق • شبكتك المحلية', langBtn: 'EN',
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
      openAdminNow: 'فتح صفحة تسجيل دخول الراوتر',
      routerPwHint: 'يتطلب اسم المستخدم وكلمة سر صفحة الراوتر (المكتوبة على ضهر الراوتر، غير باسورد الواي فاي).',
      scanNow: 'فحص الأجهزة المتصلة الآن', scanning: 'جارٍ فحص الشبكة...',
      discovered: 'الأجهزة المكتشفة', noDevices: 'اضغط "فحص الأجهزة" لاكتشاف الأجهزة المتصلة على نفس الراوتر.',
      arpNote: 'ملاحظة: أندرويد 10+ يخفي عناوين MAC للأجهزة الأخرى لحماية الخصوصية، لكن يمكنك تسجيل MAC الجهاز يدوياً واستخدام Wake-on-LAN أو فتح لوحة الراوتر.',
      honestNote: 'حقيقة تقنية مهمة: بدون روت أو باسورد الراوتر، أي تطبيق أندرويد لا يستطيع فصل أجهزة الآخرين أو قياس جيجابايتهم مباشرة. التحكم الحقيقي يتم من لوحة الراوتر المدمجة أو عبر ربط MikroTik / OpenWrt / خادم NetGuard.',
      runSpeed: 'فحص السرعة الحقيقي', testing: 'جارٍ القياس...',
      runDiag: 'تشخيص Ping / DNS', dlSpeed: 'التحميل', ping: 'البنج',
      speedHistory: 'سجل فحوصات السرعة',
      routerCenter: 'مركز التحكم في راوترك',
      routerDesc: 'يفتح التطبيق صفحة تسجيل دخول الراوتر الأصلية (WE / Huawei / ZTE / TP-Link / D-Link / Tenda / MikroTik) مباشرة داخل التطبيق.',
      customGw: 'عنوان بوابة مخصص', open: 'فتح',
      commonGws: 'عناوين الراوترات الشائعة',
      guideTitle: 'أين تجد الفصل وتحديد السرعة داخل الراوتر؟',
      guideItems: [
        'WE / Huawei (DG8045 / HG630): Network → WLAN / Security → MAC Filter أو Parental Control / Bandwidth Control.',
        'ZTE (ZXHN H168N): Local Network → WLAN → Access Control أو Internet → QoS.',
        'TP-Link: Security → Access Control / MAC Filtering، و Bandwidth Control لتحديد السرعة.',
        'Tenda / D-Link: Attached Devices → Block / Speed Limit.'
      ],
      apiTitle: 'ربط مباشر اختياري (MikroTik / OpenWrt)',
      apiUrl: 'عنوان API الراوتر', apiUser: 'اسم المستخدم', apiPass: 'كلمة المرور', testApi: 'اختبار الاتصال',
      quotaPlan: 'خطة الباقة الشهرية', pkgGb: 'حجم الباقة (GB)', usedGb: 'المستهلك (GB)',
      savePlan: 'حفظ الخطة', daysLeft: 'الأيام المتبقية', renewalDay: 'يوم التجديد (1-31)',
      remainingGb: 'المتبقي', dailyAllow: 'المسموح يومياً', daysShort: 'أيام', perDay: 'GB/يوم',
      changePw: 'تغيير كلمة مرور التطبيق', curPw: 'الحالية', newPw: 'الجديدة', savePw: 'تحديث',
      exportShare: 'مشاركة تقرير الأجهزة (CSV)', lockApp: 'قفل التطبيق الآن',
      themeToggle: 'تبديل الوضع (داكن/فاتح)',
      hints: { router: 'الراوتر', this_phone: 'هاتفك', camera: 'كاميرا', printer: 'طابعة', pc: 'كمبيوتر', web: 'جهاز شبكة', device: 'جهاز' },
      editDev: 'تفاصيل الجهاز', customName: 'الاسم المخصص', group: 'المجموعة', macAddr: 'عنوان MAC (لـ WoL)',
      speedGoal: 'الحد المخطط (Mbps)', quotaGoal: 'السعة المخططة (GB)', notes: 'ملاحظات',
      save: 'حفظ', close: 'إغلاق', wol: 'تشغيل عن بُعد (WoL)', copyIp: 'نسخ IP',
      groups: { admin: 'الأدمن', family: 'العائلة', kids: 'الأطفال', guest: 'الضيوف', iot: 'أجهزة ذكية' },
      saved: 'تم الحفظ.', copied: 'تم النسخ.', wolSent: 'تم إرسال حزمة Wake-on-LAN.',
      wolErr: 'أدخل عنوان MAC صحيح أولاً (AA:BB:CC:DD:EE:FF).',
      speedFail: 'تعذّر القياس المباشر — تأكد من الاتصال بالإنترنت.'
    },
    en: {
      brand: 'NetGuard', brandSub: 'App Lock • Local LAN', langBtn: 'عربي',
      setupTitle: 'Set App Lock Password', loginTitle: 'Unlock NetGuard',
      setupSub: 'Create a password to lock this app on your phone (PBKDF2-SHA256). This is separate from your router password.',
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
      openAdminNow: 'Open Router Login Page',
      routerPwHint: 'Requires your router admin password (printed on the router sticker, not the Wi-Fi password).',
      scanNow: 'Scan Connected Devices', scanning: 'Scanning LAN...',
      discovered: 'Discovered Devices', noDevices: 'Tap "Scan" to discover live devices on your current router.',
      arpNote: 'Note: Android 10+ restricts neighbor MAC visibility for privacy. You can save a MAC manually for Wake-on-LAN or manage devices inside the Router Admin panel.',
      honestNote: 'Important: Without root or router admin access, no Android app can silently cut or meter other devices on arbitrary routers. Real blocking & speed caps happen via the built-in Router Admin browser, or MikroTik / OpenWrt / NetGuard Server API.',
      runSpeed: 'Run Real Speed Test', testing: 'Measuring...',
      runDiag: 'Ping / DNS Diagnostics', dlSpeed: 'Download', ping: 'Ping',
      speedHistory: 'Speed Test History',
      routerCenter: 'Router Control Center',
      routerDesc: 'Opens your router’s official login page (WE / Huawei / ZTE / TP-Link / D-Link / Tenda / MikroTik) right inside the app.',
      customGw: 'Custom Gateway URL', open: 'Open',
      commonGws: 'Common Router Gateways',
      guideTitle: 'Where to find Block & Speed Limit inside routers',
      guideItems: [
        'WE / Huawei (DG8045 / HG630): Network → WLAN / Security → MAC Filter or Bandwidth Control.',
        'ZTE (ZXHN H168N): Local Network → WLAN → Access Control or Internet → QoS.',
        'TP-Link: Security → Access Control / MAC Filtering, and Bandwidth Control.',
        'Tenda / D-Link: Attached Devices → Block / Speed Limit.'
      ],
      apiTitle: 'Optional Direct API (MikroTik / OpenWrt)',
      apiUrl: 'Router API URL', apiUser: 'Username', apiPass: 'Password', testApi: 'Test Connection',
      quotaPlan: 'Monthly Plan Tracker', pkgGb: 'Plan Size (GB)', usedGb: 'Used (GB)',
      savePlan: 'Save Plan', daysLeft: 'Days Left', renewalDay: 'Renewal Day (1-31)',
      remainingGb: 'Remaining', dailyAllow: 'Allowed / day', daysShort: 'days', perDay: 'GB/day',
      changePw: 'Change App Lock Password', curPw: 'Current', newPw: 'New', savePw: 'Update',
      exportShare: 'Share Devices Report (CSV)', lockApp: 'Lock App Now',
      themeToggle: 'Toggle Theme (Dark/Light)',
      hints: { router: 'Router', this_phone: 'This Phone', camera: 'Camera', printer: 'Printer', pc: 'PC', web: 'Web Device', device: 'Device' },
      editDev: 'Device Details', customName: 'Custom Name', group: 'Group', macAddr: 'MAC (for WoL)',
      speedGoal: 'Planned Cap (Mbps)', quotaGoal: 'Planned Quota (GB)', notes: 'Notes',
      save: 'Save', close: 'Close', wol: 'Wake-on-LAN', copyIp: 'Copy IP',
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
      savedDevices: {}, // ip -> { name, group, mac, speedGoal, quotaGoal, notes }
      lastScan: [],
      speedHistory: [],
      apiMode: 'mikrotik', apiUrl: 'http://192.168.88.1', apiUser: 'admin'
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
  let auth = { configured: false, lockSecondsLeft: 0 };
  if (N) { try { auth = JSON.parse(N.getAuthStatus()); } catch (e) {} }
  else { auth = { configured: !!localStorage.getItem('ng_apk_pw'), lockSecondsLeft: 0 }; }

  let tab = 'home';
  let wifi = { connected: false, ssid: '', gatewayIp: '192.168.1.1', phoneIp: '', band: '', linkSpeedMbps: 0, rssiDbm: 0, dns: [], locationGranted: true };
  let scanning = false;
  let scanProgress = 0;
  let scanFound = 0;
  let arpVisible = true;
  let diag = null;
  let testingSpeed = false;
  let selectedIp = null;
  let apiResult = '';

  function refreshWifi() {
    if (N) {
      try { wifi = JSON.parse(N.getWifiInfo()); } catch (e) {}
    } else {
      wifi = { connected: true, ssid: 'Demo_WiFi', gatewayIp: '192.168.1.1', phoneIp: '192.168.1.10', band: '5 GHz', linkSpeedMbps: 433, rssiDbm: -48, dns: ['1.1.1.1'], locationGranted: true };
    }
  }
  refreshWifi();

  function toast(msg) {
    const root = document.getElementById('toast-root');
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    root.appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }

  window.__onPermissionResult = () => { refreshWifi(); render(); };
  window.__handleBack = () => {
    if (selectedIp) { selectedIp = null; render(); return true; }
    if (tab !== 'home') { tab = 'home'; render(); return true; }
    return false;
  };
  window.__onScanUpdate = (res) => {
    if (!res.done) {
      scanning = true; scanProgress = res.progress || 0; scanFound = res.foundCount || 0;
      const pEl = document.getElementById('scan-prog-bar');
      const tEl = document.getElementById('scan-prog-txt');
      if (pEl) pEl.style.width = scanProgress + '%';
      if (tEl) tEl.textContent = `${scanProgress}% • ${scanFound}`;
    } else {
      scanning = false; scanProgress = 100;
      arpVisible = res.arpVisible !== false;
      data.lastScan = res.devices || [];
      save(); render();
    }
  };
  window.__onDiagResult = (res) => { diag = res.checks || []; render(); };
  window.__onSpeedResult = (res) => {
    testingSpeed = false;
    if (res.ok) {
      const now = new Date();
      data.speedHistory.unshift({
        time: `${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}`,
        down: res.downMbps, ping: res.pingMs
      });
      data.speedHistory = data.speedHistory.slice(0, 12);
      save();
      toast(`${res.downMbps} Mbps • ${res.pingMs} ms`);
    } else {
      toast(T().speedFail);
    }
    render();
  };
  window.__onApiResult = (res) => {
    apiResult = res.ok ? `OK (HTTP ${res.code})` : `Failed (${res.error || res.code || 'err'})`;
    render();
  };

  function startScan() {
    if (scanning) return;
    scanning = true; scanProgress = 5; scanFound = 0; render();
    if (N) N.scanLan('__onScanUpdate');
    else setTimeout(() => window.__onScanUpdate({ done: true, arpVisible: true, devices: [
      { ip: '192.168.1.1', mac: 'BC:14:85:00:00:01', hostname: 'router.lan', latencyMs: 3, hint: 'router', isGateway: true },
      { ip: '192.168.1.10', mac: '', hostname: 'this-phone', latencyMs: 0, hint: 'this_phone', isSelf: true }
    ] }), 600);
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
        ${!wifi.locationGranted && wifi.connected ? `
          <div class="subtle row between"><span class="muted">${tr.grantLoc}</span><button id="btn-grant" class="btn btn-primary btn-sm">${tr.grantBtn}</button></div>
        ` : ''}
        <div class="grid2">
          <div class="kpi"><div class="muted">${tr.gateway}</div><div class="kpi-val ltr mono">${esc(wifi.gatewayIp)}</div></div>
          <div class="kpi"><div class="muted">${tr.phoneIp}</div><div class="kpi-val ltr mono">${esc(wifi.phoneIp || '—')}</div></div>
          <div class="kpi"><div class="muted">${tr.linkSpd}</div><div class="kpi-val ltr">${wifi.linkSpeedMbps || 0} <small class="muted">Mbps</small></div></div>
          <div class="kpi"><div class="muted">${tr.signal}</div><div class="kpi-val ltr">${wifi.rssiDbm ? `${wifi.rssiDbm} dBm` : '—'}</div></div>
        </div>
        <button id="btn-open-gw" class="btn btn-primary btn-full">${tr.openAdminNow} (<span class="ltr">${esc(wifi.gatewayIp)}</span>)</button>
        <div class="muted" style="text-align:center;">${tr.routerPwHint}</div>
        <button id="btn-go-scan" class="btn btn-ghost btn-full">${tr.scanNow}</button>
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

      <div class="subtle muted">${tr.honestNote}</div>
    `;
  }

  function renderDevices() {
    const tr = T();
    const list = data.lastScan || [];
    return `
      <div class="card">
        <div class="row between">
          <h2 class="card-title">${tr.discovered} (${list.length})</h2>
          <button id="btn-scan" class="btn btn-primary btn-sm" ${scanning ? 'disabled' : ''}>${scanning ? tr.scanning : tr.scanNow}</button>
        </div>
        ${scanning ? `
          <div class="progress"><span id="scan-prog-bar" style="width:${scanProgress}%;"></span></div>
          <div id="scan-prog-txt" class="muted ltr">${scanProgress}% • ${scanFound}</div>
        ` : ''}
        ${!list.length && !scanning ? `<div class="subtle muted">${tr.noDevices}</div>` : ''}
        ${list.map(d => {
          const saved = data.savedDevices[d.ip] || {};
          const displayName = saved.name || d.hostname || (d.isGateway ? tr.hints.router : d.isSelf ? tr.hints.this_phone : `${tr.hints[d.hint] || tr.hints.device} (${d.ip.split('.').pop()})`);
          return `
            <div class="dev-item" data-ip="${esc(d.ip)}">
              <div style="min-width:0;">
                <div style="font-weight:700;">${esc(displayName)}</div>
                <div class="muted ltr mono">${esc(d.ip)}${(saved.mac || d.mac) ? ` • ${esc(saved.mac || d.mac)}` : ''}</div>
              </div>
              <div style="text-align:end;">
                <span class="badge ${d.isGateway ? 'b-info' : d.isSelf ? 'b-ok' : 'b-muted'}">${esc(tr.hints[d.hint] || d.hint)}</span>
                <div class="muted ltr" style="margin-top:2px;">${d.latencyMs > 0 ? `${d.latencyMs} ms` : ''}</div>
              </div>
            </div>
          `;
        }).join('')}
        ${!arpVisible && list.length ? `<div class="subtle muted">${tr.arpNote}</div>` : ''}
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
        ${diag ? `
          <div style="display:flex; flex-direction:column; gap:6px;">
            ${diag.map(x => `<div class="subtle row between"><strong class="ltr mono">${esc(x.target)} <small class="muted">(${esc(x.role)})</small></strong><span class="badge ${x.reachable ? 'b-ok' : 'b-err'} ltr">${x.reachable ? `${x.latencyMs} ms` : 'OFF'}</span></div>`).join('')}
          </div>
        ` : ''}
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
        <h2 class="card-title">${tr.routerCenter}</h2>
        <div class="muted">${tr.routerDesc}</div>
        <button id="btn-open-detected" class="btn btn-primary btn-full">${tr.openAdminNow} (<span class="ltr">${esc(wifi.gatewayIp)}</span>)</button>
        <div class="row">
          <input id="custom-gw" class="input ltr mono" style="flex:1;" value="http://${esc(wifi.gatewayIp)}" />
          <button id="btn-open-custom" class="btn btn-ghost">${tr.open}</button>
        </div>
        <div class="muted">${tr.commonGws}:</div>
        <div class="row">
          ${gws.map(ip => `<button class="btn btn-ghost btn-sm ltr mono" data-open-ip="${ip}">${ip}</button>`).join('')}
        </div>
      </div>

      <div class="card">
        <h2 class="card-title">${tr.guideTitle}</h2>
        ${tr.guideItems.map(i => `<div class="subtle muted">${esc(i)}</div>`).join('')}
      </div>

      <div class="card">
        <h2 class="card-title">${tr.apiTitle}</h2>
        <select id="api-mode" class="input">
          <option value="mikrotik" ${data.apiMode === 'mikrotik' ? 'selected' : ''}>MikroTik RouterOS v7 REST</option>
          <option value="openwrt" ${data.apiMode === 'openwrt' ? 'selected' : ''}>OpenWrt ubus JSON-RPC</option>
        </select>
        <input id="api-url" class="input ltr mono" placeholder="${tr.apiUrl}" value="${esc(data.apiUrl)}" />
        <div class="grid2">
          <input id="api-user" class="input ltr" placeholder="${tr.apiUser}" value="${esc(data.apiUser)}" />
          <input id="api-pass" type="password" class="input" placeholder="${tr.apiPass}" />
        </div>
        <button id="btn-test-api" class="btn btn-ghost">${tr.testApi}</button>
        ${apiResult ? `<div class="subtle ltr mono">${esc(apiResult)}</div>` : ''}
      </div>
    `;
  }

  function renderSecurity() {
    const tr = T();
    return `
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
    if (!selectedIp) return '';
    const tr = T();
    const scanned = (data.lastScan || []).find(x => x.ip === selectedIp) || { ip: selectedIp, mac: '' };
    const saved = data.savedDevices[selectedIp] || {};
    return `
      <div class="modal-bg" id="sheet-bg">
        <div class="sheet">
          <div class="row between"><h3 class="card-title">${tr.editDev}</h3><button id="sh-close" class="btn btn-ghost btn-sm">${tr.close}</button></div>
          <div class="subtle ltr mono">${esc(selectedIp)}${(saved.mac || scanned.mac) ? ` • ${esc(saved.mac || scanned.mac)}` : ''}</div>
          <div class="row">
            <button id="sh-copy-ip" class="btn btn-ghost btn-sm">${tr.copyIp}</button>
            <button id="sh-wol" class="btn btn-ghost btn-sm">${tr.wol}</button>
          </div>
          <form id="sh-form" style="display:flex; flex-direction:column; gap:9px;">
            <div><label class="label">${tr.customName}</label><input name="name" class="input" value="${esc(saved.name || scanned.hostname || '')}" /></div>
            <div class="grid2">
              <div><label class="label">${tr.group}</label><select name="group" class="input">${Object.entries(tr.groups).map(([k, v]) => `<option value="${k}" ${saved.group === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
              <div><label class="label">${tr.macAddr}</label><input name="mac" class="input ltr mono" placeholder="AA:BB:CC:DD:EE:FF" value="${esc(saved.mac || scanned.mac || '')}" /></div>
              <div><label class="label">${tr.speedGoal}</label><input name="speedGoal" type="number" class="input ltr" value="${saved.speedGoal || 0}" /></div>
              <div><label class="label">${tr.quotaGoal}</label><input name="quotaGoal" type="number" class="input ltr" value="${saved.quotaGoal || 0}" /></div>
            </div>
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
          if (r.ok) { auth.configured = true; unlocked = true; refreshWifi(); render(); }
          else { err.textContent = r.error || T().wrongPw; err.classList.remove('hidden'); }
        } else {
          const r = N ? JSON.parse(N.verifyPassword(pw)) : { ok: pw === localStorage.getItem('ng_apk_pw') };
          if (r.ok) { unlocked = true; refreshWifi(); render(); }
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
    const body = tab === 'home' ? renderHome() : tab === 'devices' ? renderDevices() : tab === 'speed' ? renderSpeed() : tab === 'router' ? renderRouter() : renderSecurity();

    root.innerHTML = `
      <header class="topbar">
        <div class="brand">
          <div class="brand-dot">${icons.security}</div>
          <div><div class="top-title">${tr.brand}</div><div class="top-sub">${tr.brandSub}</div></div>
        </div>
        <div class="top-actions">
          <button id="t-lang" class="btn btn-ghost btn-sm">${tr.langBtn}</button>
        </div>
      </header>
      <main class="main">${body}</main>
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
    document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click', () => { tab = b.dataset.tab; render(); }));
    document.getElementById('t-lang').addEventListener('click', () => { data.lang = data.lang === 'ar' ? 'en' : 'ar'; syncDir(); save(); render(); });

    const rw = document.getElementById('btn-ref-wifi'); if (rw) rw.addEventListener('click', () => { refreshWifi(); render(); });
    const bg = document.getElementById('btn-grant'); if (bg && N) bg.addEventListener('click', () => N.requestLocationPermission());
    const og = document.getElementById('btn-open-gw'); if (og) og.addEventListener('click', () => { if (N) N.openRouterAdmin('http://' + wifi.gatewayIp); else toast('http://' + wifi.gatewayIp); });
    const gs = document.getElementById('btn-go-scan'); if (gs) gs.addEventListener('click', () => { tab = 'devices'; startScan(); });
    const bs = document.getElementById('btn-scan'); if (bs) bs.addEventListener('click', startScan);

    const qRenew = document.getElementById('q-renew');
    const qDays = document.getElementById('q-days');
    if (qRenew && qDays) {
      qRenew.addEventListener('input', () => {
        const d = calcDaysUntilRenewal(qRenew.value);
        if (d !== null) qDays.value = String(d);
      });
      qDays.addEventListener('input', () => {
        qRenew.value = '';
      });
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

    document.querySelectorAll('[data-ip]').forEach(el => el.addEventListener('click', () => { selectedIp = el.dataset.ip; render(); }));

    const sp = document.getElementById('btn-speed');
    if (sp) sp.addEventListener('click', () => {
      testingSpeed = true; render();
      if (N) N.runSpeedTest(wifi.gatewayIp, '__onSpeedResult');
      else setTimeout(() => window.__onSpeedResult({ ok: true, downMbps: 24.5, pingMs: 22 }), 500);
    });
    const dg = document.getElementById('btn-diag');
    if (dg) dg.addEventListener('click', () => {
      if (N) N.runDiagnostics(wifi.gatewayIp, '__onDiagResult');
      else window.__onDiagResult({ checks: [{ target: wifi.gatewayIp, role: 'GATEWAY', reachable: true, latencyMs: 3 }, { target: '1.1.1.1', role: 'DNS', reachable: true, latencyMs: 21 }] });
    });

    const od = document.getElementById('btn-open-detected'); if (od) od.addEventListener('click', () => { if (N) N.openRouterAdmin('http://' + wifi.gatewayIp); });
    const oc = document.getElementById('btn-open-custom'); if (oc) oc.addEventListener('click', () => {
      const u = document.getElementById('custom-gw').value.trim();
      if (N) N.openRouterAdmin(u.startsWith('http') ? u : 'http://' + u);
    });
    document.querySelectorAll('[data-open-ip]').forEach(b => b.addEventListener('click', () => { if (N) N.openRouterAdmin('http://' + b.dataset.openIp); }));

    const ta = document.getElementById('btn-test-api');
    if (ta) ta.addEventListener('click', () => {
      data.apiMode = document.getElementById('api-mode').value;
      data.apiUrl = document.getElementById('api-url').value.trim();
      data.apiUser = document.getElementById('api-user').value.trim();
      save();
      if (N) N.testRouterApi(data.apiMode, data.apiUrl, data.apiUser, document.getElementById('api-pass').value, '__onApiResult');
    });

    const pf = document.getElementById('pw-form');
    if (pf) pf.addEventListener('submit', (e) => {
      e.preventDefault();
      const r = N ? JSON.parse(N.changePassword(document.getElementById('cur-pw').value, document.getElementById('new-pw').value)) : { ok: true };
      toast(r.ok ? tr.saved : (r.error || tr.wrongPw));
      if (r.ok) pf.reset();
    });
    const bt = document.getElementById('btn-theme'); if (bt) bt.addEventListener('click', () => { data.theme = data.theme === 'dark' ? 'light' : 'dark'; syncDir(); save(); render(); });
    const bl = document.getElementById('btn-lock'); if (bl) bl.addEventListener('click', () => { unlocked = false; selectedIp = null; render(); });
    const sc = document.getElementById('btn-share-csv');
    if (sc) sc.addEventListener('click', () => {
      const header = data.lang === 'en' ? 'IP,Name,Group,MAC,LatencyMs' : 'IP,الاسم,المجموعة,MAC,البنج';
      const rows = (data.lastScan || []).map(d => {
        const sv = data.savedDevices[d.ip] || {};
        return `${d.ip},"${(sv.name || d.hostname || '').replace(/"/g, '""')}",${sv.group || ''},${sv.mac || d.mac || ''},${d.latencyMs}`;
      });
      const csv = [header, ...rows].join('\n');
      if (N) N.shareText('NetGuard Devices Report', csv);
      else toast(csv);
    });

    // Sheet
    const sbg = document.getElementById('sheet-bg'); if (sbg) sbg.addEventListener('click', (e) => { if (e.target === sbg) { selectedIp = null; render(); } });
    const scl = document.getElementById('sh-close'); if (scl) scl.addEventListener('click', () => { selectedIp = null; render(); });
    const sci = document.getElementById('sh-copy-ip'); if (sci) sci.addEventListener('click', () => { if (N) N.copyToClipboard(selectedIp); toast(tr.copied); });
    const swol = document.getElementById('sh-wol');
    if (swol) swol.addEventListener('click', () => {
      const macInp = document.querySelector('#sh-form input[name="mac"]');
      const mac = (macInp ? macInp.value : '').trim();
      const r = N ? JSON.parse(N.sendWakeOnLan(mac)) : { ok: !!mac };
      toast(r.ok ? tr.wolSent : tr.wolErr);
    });
    const sf = document.getElementById('sh-form');
    if (sf) sf.addEventListener('submit', (e) => {
      e.preventDefault();
      const fd = new FormData(sf);
      data.savedDevices[selectedIp] = {
        name: String(fd.get('name') || '').trim(),
        group: String(fd.get('group') || 'family'),
        mac: String(fd.get('mac') || '').trim().toUpperCase(),
        speedGoal: Number(fd.get('speedGoal') || 0),
        quotaGoal: Number(fd.get('quotaGoal') || 0),
        notes: String(fd.get('notes') || '').trim()
      };
      save(); selectedIp = null; render(); toast(tr.saved);
    });
  }

  render();
})();
