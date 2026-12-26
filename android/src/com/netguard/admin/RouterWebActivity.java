package com.netguard.admin;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * Built-in universal browser for logging into ANY home router's own admin panel
 * (WE/Huawei, ZTE, TP-Link, D-Link, Tenda, MikroTik, OpenWrt, etc.) using the
 * router owner's credentials.
 */
public class RouterWebActivity extends Activity {
    public static final String EXTRA_URL = "router_url";
    private WebView webView;
    private TextView urlTitle;
    private ProgressBar progressBar;
    private String currentUrl = "http://192.168.1.1";

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        String extra = getIntent().getStringExtra(EXTRA_URL);
        if (extra != null && (extra.startsWith("http://") || extra.startsWith("https://"))) {
            currentUrl = extra;
        }

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#0F1419"));

        // Toolbar
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(Color.parseColor("#141B22"));
        bar.setPadding(16, 18, 16, 18);

        Button btnClose = makeBtn("✕");
        btnClose.setOnClickListener(v -> finish());

        urlTitle = new TextView(this);
        urlTitle.setText(currentUrl);
        urlTitle.setTextColor(Color.parseColor("#EDF2F7"));
        urlTitle.setTextSize(13f);
        urlTitle.setSingleLine(true);
        urlTitle.setPadding(16, 0, 12, 0);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        urlTitle.setLayoutParams(titleLp);

        Button btnProto = makeBtn("HTTP/S");
        btnProto.setOnClickListener(v -> {
            String toggled = currentUrl.startsWith("https://")
                ? "http://" + currentUrl.substring(8)
                : "https://" + currentUrl.substring(7);
            currentUrl = toggled;
            webView.loadUrl(currentUrl);
        });

        Button btnReload = makeBtn("↻");
        btnReload.setOnClickListener(v -> webView.reload());

        Button btnExt = makeBtn("↗");
        btnExt.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(currentUrl)));
            } catch (Exception ignored) {}
        });

        bar.addView(btnClose);
        bar.addView(urlTitle);
        bar.addView(btnProto);
        bar.addView(btnReload);
        bar.addView(btnExt);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 6));

        webView = new WebView(this);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setUseWideViewPort(true);
        ws.setLoadWithOverviewMode(true);
        ws.setBuiltInZoomControls(true);
        ws.setDisplayZoomControls(false);
        ws.setSupportZoom(true);
        webView.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                progressBar.setVisibility(newProgress < 100 ? View.VISIBLE : View.GONE);
                progressBar.setProgress(newProgress);
            }
        });

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                if (url != null) {
                    currentUrl = url;
                    urlTitle.setText(url);
                }
            }

            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                // Honest user confirmation for self-signed local router certificates
                new AlertDialog.Builder(RouterWebActivity.this)
                    .setTitle("شهادة HTTPS غير موثوقة / Untrusted Certificate")
                    .setMessage("الراوترات المنزلية تستخدم أحياناً شهادة محلية ذاتية التوقيع. هل تثق بهذا العنوان وتريد المتابعة؟\n" + error.getUrl())
                    .setPositiveButton("متابعة / Proceed", (d, w) -> handler.proceed())
                    .setNegativeButton("إلغاء / Cancel", (d, w) -> handler.cancel())
                    .setOnCancelListener(d -> handler.cancel())
                    .show();
            }
        });

        root.addView(bar);
        root.addView(progressBar);
        root.addView(webView);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars());
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            } else {
                v.setPadding(
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom()
                );
            }
            return insets;
        });
        setContentView(root);
        webView.loadUrl(currentUrl);
    }

    private Button makeBtn(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.parseColor("#5EEAD4"));
        b.setTextSize(12f);
        b.setBackgroundColor(Color.TRANSPARENT);
        b.setPadding(16, 8, 16, 8);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        b.setLayoutParams(lp);
        return b;
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) webView.destroy();
        super.onDestroy();
    }
}
