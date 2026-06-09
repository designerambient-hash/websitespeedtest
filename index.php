<?php
session_start();
require_once 'includes/SpeedChecker.php';

$result = null;
$error = null;
$url = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['url'])) {
    $url = trim($_POST['url']);

    // Add scheme if missing
    if (!preg_match('/^https?:\/\//i', $url)) {
        $url = 'https://' . $url;
    }

    // Validate URL
    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        $error = "Invalid URL. Please enter a valid website address.";
    } else {
        $checker = new SpeedChecker($url);
        $result = $checker->analyze();
        if (isset($result['error'])) {
            $error = $result['error'];
            $result = null;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SpeedLens — Website Performance Analyzer</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="css/style.css">
</head>
<body>

<header class="site-header">
    <div class="container">
        <div class="logo">
            <span class="logo-icon">⚡</span>
            <span class="logo-text">SpeedLens</span>
        </div>
        <p class="logo-tagline">Website Performance Analyzer</p>
    </div>
</header>

<main class="container">

    <!-- Hero + Search -->
    <section class="hero">
        <h1 class="hero-title">How fast is your website?</h1>
        <p class="hero-sub">Get a full performance report — load time, page size, server response, and actionable fixes.</p>

        <form method="POST" action="" class="search-form" id="analyzeForm">
            <div class="input-wrap">
                <span class="input-icon">🌐</span>
                <input
                    type="text"
                    name="url"
                    id="urlInput"
                    placeholder="https://example.com"
                    value="<?= htmlspecialchars($url) ?>"
                    autocomplete="off"
                    required
                >
                <button type="submit" class="btn-analyze" id="analyzeBtn">
                    <span class="btn-text">Analyze</span>
                    <span class="btn-loader" style="display:none">
                        <span class="spinner"></span> Testing...
                    </span>
                </button>
            </div>
        </form>

        <?php if ($error): ?>
        <div class="alert alert-error">
            <span>⚠️</span> <?= htmlspecialchars($error) ?>
        </div>
        <?php endif; ?>
    </section>

    <?php if ($result): ?>

    <!-- ====== REPORT ====== -->
    <section class="report" id="report">

        <!-- Report Header -->
        <div class="report-header">
            <div>
                <h2 class="report-title">Performance Report</h2>
                <p class="report-url">
                    <a href="<?= htmlspecialchars($result['final_url']) ?>" target="_blank" rel="noopener">
                        <?= htmlspecialchars($result['final_url']) ?>
                    </a>
                </p>
                <p class="report-time">Tested on <?= date('D, d M Y \a\t H:i:s T') ?></p>
            </div>
            <div class="overall-score-wrap">
                <div class="overall-score score-<?= $result['grade'] ?>">
                    <span class="score-letter"><?= $result['grade'] ?></span>
                    <span class="score-label">Grade</span>
                </div>
                <p class="score-pct"><?= $result['score'] ?>/100</p>
            </div>
        </div>

        <!-- Key Metrics Row -->
        <div class="metrics-grid">

            <div class="metric-card">
                <div class="metric-icon">⏱️</div>
                <div class="metric-value <?= getMetricClass($result['load_time'], 1.5, 3.0) ?>"><?= number_format($result['load_time'], 2) ?>s</div>
                <div class="metric-label">Total Load Time</div>
                <div class="metric-bar">
                    <div class="metric-fill <?= getMetricClass($result['load_time'], 1.5, 3.0) ?>" style="width:<?= min(100, ($result['load_time']/5)*100) ?>%"></div>
                </div>
                <div class="metric-bench">
                    <span class="good">Good &lt;1.5s</span>
                    <span class="poor">Poor &gt;3s</span>
                </div>
            </div>

            <div class="metric-card">
                <div class="metric-icon">🚀</div>
                <div class="metric-value <?= getMetricClass($result['ttfb'], 0.2, 0.6) ?>"><?= number_format($result['ttfb'] * 1000, 0) ?>ms</div>
                <div class="metric-label">TTFB (Server Response)</div>
                <div class="metric-bar">
                    <div class="metric-fill <?= getMetricClass($result['ttfb'], 0.2, 0.6) ?>" style="width:<?= min(100, ($result['ttfb']/1)*100) ?>%"></div>
                </div>
                <div class="metric-bench">
                    <span class="good">Good &lt;200ms</span>
                    <span class="poor">Poor &gt;600ms</span>
                </div>
            </div>

            <div class="metric-card">
                <div class="metric-icon">📦</div>
                <div class="metric-value <?= getMetricClass($result['page_size_kb'] / 1024, 1, 3) ?>"><?= $result['page_size_human'] ?></div>
                <div class="metric-label">Page Size</div>
                <div class="metric-bar">
                    <div class="metric-fill <?= getMetricClass($result['page_size_kb'] / 1024, 1, 3) ?>" style="width:<?= min(100, ($result['page_size_kb']/5000)*100) ?>%"></div>
                </div>
                <div class="metric-bench">
                    <span class="good">Good &lt;1MB</span>
                    <span class="poor">Poor &gt;3MB</span>
                </div>
            </div>

            <div class="metric-card">
                <div class="metric-icon">🔁</div>
                <div class="metric-value <?= $result['redirect_count'] > 1 ? 'metric-poor' : ($result['redirect_count'] > 0 ? 'metric-warn' : 'metric-good') ?>">
                    <?= $result['redirect_count'] ?>
                </div>
                <div class="metric-label">Redirects</div>
                <div class="metric-bar">
                    <div class="metric-fill <?= $result['redirect_count'] > 1 ? 'metric-poor' : ($result['redirect_count'] > 0 ? 'metric-warn' : 'metric-good') ?>" style="width:<?= min(100, ($result['redirect_count']/3)*100) ?>%"></div>
                </div>
                <div class="metric-bench">
                    <span class="good">Good = 0</span>
                    <span class="poor">Poor &gt;2</span>
                </div>
            </div>

            <div class="metric-card">
                <div class="metric-icon">📊</div>
                <div class="metric-value"><?= $result['http_code'] ?></div>
                <div class="metric-label">HTTP Status</div>
                <div class="status-badge <?= $result['http_code'] == 200 ? 'status-ok' : 'status-warn' ?>">
                    <?= $result['http_code'] == 200 ? '✓ OK' : '⚠ Check' ?>
                </div>
            </div>

            <div class="metric-card">
                <div class="metric-icon">🔒</div>
                <div class="metric-value"><?= $result['is_https'] ? 'HTTPS' : 'HTTP' ?></div>
                <div class="metric-label">Protocol</div>
                <div class="status-badge <?= $result['is_https'] ? 'status-ok' : 'status-warn' ?>">
                    <?= $result['is_https'] ? '✓ Secure' : '⚠ Not Secure' ?>
                </div>
            </div>

        </div>

        <!-- Two Column Layout -->
        <div class="report-cols">

            <!-- LEFT: Checks & Headers -->
            <div class="report-col">

                <!-- Performance Checks -->
                <div class="card">
                    <h3 class="card-title">🔍 Performance Checks</h3>
                    <div class="checks-list">
                        <?php foreach ($result['checks'] as $check): ?>
                        <div class="check-item check-<?= $check['status'] ?>">
                            <span class="check-icon">
                                <?= $check['status'] === 'pass' ? '✅' : ($check['status'] === 'warn' ? '⚠️' : '❌') ?>
                            </span>
                            <div class="check-content">
                                <div class="check-name"><?= htmlspecialchars($check['name']) ?></div>
                                <div class="check-desc"><?= htmlspecialchars($check['description']) ?></div>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                </div>

            </div>

            <!-- RIGHT: Server Info + Recommendations -->
            <div class="report-col">

                <!-- Server Information -->
                <div class="card">
                    <h3 class="card-title">🖥️ Server Information</h3>
                    <table class="info-table">
                        <tr>
                            <td class="info-key">IP Address</td>
                            <td class="info-val"><?= htmlspecialchars($result['ip'] ?? 'N/A') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">Server</td>
                            <td class="info-val"><?= htmlspecialchars($result['server_header'] ?? 'Not disclosed') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">Content-Type</td>
                            <td class="info-val"><?= htmlspecialchars($result['content_type'] ?? 'N/A') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">Content Encoding</td>
                            <td class="info-val"><?= htmlspecialchars($result['content_encoding'] ?? 'None') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">Cache-Control</td>
                            <td class="info-val"><?= htmlspecialchars($result['cache_control'] ?? 'Not set') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">X-Powered-By</td>
                            <td class="info-val"><?= htmlspecialchars($result['x_powered_by'] ?? 'Not disclosed') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">DNS Lookup Time</td>
                            <td class="info-val"><?= number_format($result['namelookup_time'] * 1000, 2) ?>ms</td>
                        </tr>
                        <tr>
                            <td class="info-key">Connect Time</td>
                            <td class="info-val"><?= number_format($result['connect_time'] * 1000, 2) ?>ms</td>
                        </tr>
                        <tr>
                            <td class="info-key">SSL Handshake</td>
                            <td class="info-val"><?= $result['is_https'] ? number_format($result['ssl_time'] * 1000, 2) . 'ms' : 'N/A' ?></td>
                        </tr>
                        <?php if (!empty($result['ssl_info'])): ?>
                        <tr>
                            <td class="info-key">SSL Issuer</td>
                            <td class="info-val"><?= htmlspecialchars($result['ssl_info']['issuer'] ?? 'Unknown') ?></td>
                        </tr>
                        <tr>
                            <td class="info-key">SSL Expiry</td>
                            <td class="info-val"><?= htmlspecialchars($result['ssl_info']['expiry'] ?? 'Unknown') ?></td>
                        </tr>
                        <?php endif; ?>
                        <?php if ($result['is_https']): ?>
                        <tr>
                            <td class="info-key">Cert Chain</td>
                            <td class="info-val">
                                <?php if ($result['ssl_verified']): ?>
                                    <span style="color:var(--green)">✓ Verified</span>
                                <?php else: ?>
                                    <span style="color:var(--yellow)">⚠ Unverified (self-signed or missing intermediate)</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <?php endif; ?>
                    </table>
                </div>

                <!-- Recommendations -->
                <?php if (!empty($result['recommendations'])): ?>
                <div class="card">
                    <h3 class="card-title">💡 Recommendations</h3>
                    <div class="reco-list">
                        <?php foreach ($result['recommendations'] as $i => $rec): ?>
                        <div class="reco-item">
                            <div class="reco-num"><?= $i + 1 ?></div>
                            <div class="reco-content">
                                <div class="reco-title"><?= htmlspecialchars($rec['title']) ?></div>
                                <div class="reco-desc"><?= htmlspecialchars($rec['description']) ?></div>
                                <?php if (!empty($rec['impact'])): ?>
                                <span class="reco-impact impact-<?= $rec['impact'] ?>"><?= ucfirst($rec['impact']) ?> Impact</span>
                                <?php endif; ?>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                </div>
                <?php endif; ?>

            </div>
        </div>

        <!-- Response Headers -->
        <div class="card">
            <h3 class="card-title">📋 Response Headers</h3>
            <div class="headers-grid">
                <?php foreach ($result['headers'] as $key => $value): ?>
                <div class="header-row">
                    <span class="header-key"><?= htmlspecialchars($key) ?></span>
                    <span class="header-val"><?= htmlspecialchars(is_array($value) ? implode(', ', $value) : $value) ?></span>
                </div>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- Timing Breakdown -->
        <div class="card">
            <h3 class="card-title">⏳ Request Timing Breakdown</h3>
            <div class="timing-chart">
                <?php
                $total = max($result['load_time'], 0.001);
                $timings = [
                    ['DNS Lookup',    $result['namelookup_time'],                     'timing-dns'],
                    ['TCP Connect',   $result['connect_time'] - $result['namelookup_time'], 'timing-tcp'],
                    ['SSL Handshake', $result['is_https'] ? max(0, $result['ssl_time'] - $result['connect_time']) : 0, 'timing-ssl'],
                    ['TTFB',          $result['ttfb'],                                 'timing-ttfb'],
                    ['Download',      max(0, $result['load_time'] - $result['ttfb']),  'timing-dl'],
                ];
                ?>
                <?php foreach ($timings as $t): ?>
                <?php if ($t[1] > 0): ?>
                <div class="timing-row">
                    <div class="timing-label"><?= $t[0] ?></div>
                    <div class="timing-bar-wrap">
                        <div class="timing-bar <?= $t[2] ?>" style="width:<?= max(2, min(100, ($t[1]/$total)*100)) ?>%"></div>
                    </div>
                    <div class="timing-val"><?= number_format($t[1] * 1000, 1) ?>ms</div>
                </div>
                <?php endif; ?>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- Export Buttons -->
        <div class="export-row">
            <button onclick="window.print()" class="btn-export">🖨️ Print / Save PDF</button>
            <button onclick="copyReport()" class="btn-export">📋 Copy Summary</button>
        </div>

    </section>
    <?php endif; ?>

    <!-- Info cards if no result yet -->
    <?php if (!$result && !$error): ?>
    <section class="features-grid">
        <div class="feature-card">
            <div class="feature-icon">⏱️</div>
            <h3>Load Time Analysis</h3>
            <p>Measure total page load, TTFB, DNS lookup, TCP connect and SSL handshake times.</p>
        </div>
        <div class="feature-card">
            <div class="feature-icon">📦</div>
            <h3>Page Size & Compression</h3>
            <p>Check page weight, GZIP/Brotli compression status, and resource efficiency.</p>
        </div>
        <div class="feature-card">
            <div class="feature-icon">🔒</div>
            <h3>Security Headers</h3>
            <p>Audit HTTPS, HSTS, CSP, X-Frame-Options and other security headers.</p>
        </div>
        <div class="feature-card">
            <div class="feature-icon">💡</div>
            <h3>Actionable Fixes</h3>
            <p>Get prioritized recommendations to improve your website's performance score.</p>
        </div>
    </section>
    <?php endif; ?>

</main>

<footer class="site-footer">
    <div class="container">
        <p>SpeedLens — Website Performance Analyzer &bull; Results may vary based on server location and network conditions.</p>
    </div>
</footer>

<script src="js/app.js"></script>

</body>
</html>

<?php
function getMetricClass($value, $goodThreshold, $poorThreshold) {
    if ($value <= $goodThreshold) return 'metric-good';
    if ($value <= $poorThreshold) return 'metric-warn';
    return 'metric-poor';
}
?>
