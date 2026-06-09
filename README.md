# ⚡ SpeedLens — Website Performance Analyzer

A GTmetrix/PageSpeed-style website speed checker and report generator built in PHP.

---

## 📁 File Structure

```
speedchecker/
├── index.php               ← Main app (UI + routing)
├── includes/
│   └── SpeedChecker.php    ← Core analysis engine (PHP class)
├── css/
│   └── style.css           ← Dark premium theme
├── js/
│   └── app.js              ← Frontend interactions
└── README.md
```

---

## ⚙️ Requirements

- **PHP 8.0+**
- **cURL extension** enabled (`php_curl`)
- **OpenSSL extension** enabled (for SSL cert checks)
- Any web server: Apache / Nginx / LiteSpeed

---

## 🚀 Installation

### Option 1 — Local (XAMPP / WAMP / Laragon)
1. Copy the `speedchecker/` folder to your `htdocs` (XAMPP) or `www` directory.
2. Visit: `http://localhost/speedchecker/`

### Option 2 — Live Server
1. Upload all files to your hosting via FTP or cPanel File Manager.
2. Visit your domain: `https://yourdomain.com/speedchecker/`

### Option 3 — PHP Built-in Server (development)
```bash
cd speedchecker
php -S localhost:8080
# Visit: http://localhost:8080
```

---

## 📊 What It Measures

| Metric | Description |
|--------|-------------|
| **Total Load Time** | End-to-end page load duration |
| **TTFB** | Time to First Byte (server response speed) |
| **Page Size** | Downloaded content size |
| **DNS Lookup** | Domain name resolution time |
| **TCP Connect** | Connection establishment time |
| **SSL Handshake** | HTTPS negotiation time |
| **Redirects** | Number of HTTP redirects |
| **HTTP Status** | Server response code |

## 🔍 Performance Checks (17 total)

- Load time & TTFB benchmarks
- Page size analysis
- HTTPS / SSL certificate validity & expiry
- GZIP / Brotli compression
- Browser caching (Cache-Control)
- Redirect chain analysis
- HTTP status code validation
- HSTS, X-Frame-Options, CSP, X-Content-Type-Options
- Referrer-Policy header audit

## 💡 Report Features

- **Performance Grade** (A–F) with weighted score
- **Metric cards** with color-coded thresholds
- **Request timing breakdown** bar chart
- **Response headers** viewer
- **Server info** panel (IP, server, SSL issuer, encoding)
- **Prioritized recommendations** with High/Medium/Low impact
- **Print / Save PDF** support
- **Copy summary** to clipboard

---

## 🔧 Customization

### Change Thresholds (in `SpeedChecker.php`)
```php
// Load time thresholds (seconds)
$goodThreshold = 1.5;
$poorThreshold = 3.0;

// TTFB thresholds (seconds)
$goodThreshold = 0.2;
$poorThreshold = 0.6;
```

### Add Your Own Checks
In the `runChecks()` method, add:
```php
$checks[] = [
    'name'        => 'Your Check Name',
    'status'      => 'pass',   // 'pass', 'warn', or 'fail'
    'description' => 'What this check found.'
];
```

---

## ⚠️ Notes

- Some websites block cURL requests (Cloudflare protection, robots.txt). This is normal.
- Results depend on your server's network location and speed.
- SSL certificate info requires the OpenSSL PHP extension.
- For production use, add rate limiting and input sanitization.

---

## 📝 License

Free to use and modify for personal and commercial projects.
