<?php

class SpeedChecker {

    private string $url;
    private array $headers = [];
    private array $curlInfo = [];
    private string $body = '';
    private int $httpCode = 0;
    private bool $sslVerified = true;

    public function __construct(string $url) {
        $this->url = $url;
    }

    public function analyze(): array {
        $curlResult = $this->fetchUrl($this->url);
        if (isset($curlResult['error'])) {
            return $curlResult;
        }

        $info     = $this->curlInfo;
        $headers  = $this->headers;
        $httpCode = $this->httpCode;
        $body     = $this->body;

        // Basic timings
        $loadTime      = (float)($info['total_time'] ?? 0);
        $ttfb          = (float)($info['starttransfer_time'] ?? 0);
        $namelookup    = (float)($info['namelookup_time'] ?? 0);
        $connectTime   = (float)($info['connect_time'] ?? 0);
        $sslTime       = (float)($info['appconnect_time'] ?? 0);
        $redirectCount = (int)($info['redirect_count'] ?? 0);
        $pageSize      = (int)($info['size_download'] ?? 0);
        $finalUrl      = $info['url'] ?? $this->url;
        $primaryIp     = $info['primary_ip'] ?? null;

        // Compute page size human
        $pageSizeKb   = round($pageSize / 1024, 2);
        $pageSizeHuman = $this->humanFilesize($pageSize);

        // Protocol check
        $isHttps = str_starts_with($finalUrl, 'https://');

        // Header extraction
        $server          = $headers['server']           ?? $headers['Server']           ?? null;
        $contentType     = $headers['content-type']     ?? $headers['Content-Type']     ?? null;
        $contentEncoding = $headers['content-encoding'] ?? $headers['Content-Encoding'] ?? null;
        $cacheControl    = $headers['cache-control']    ?? $headers['Cache-Control']    ?? null;
        $xPoweredBy      = $headers['x-powered-by']     ?? $headers['X-Powered-By']     ?? null;
        $hsts            = $headers['strict-transport-security'] ?? $headers['Strict-Transport-Security'] ?? null;
        $xFrame          = $headers['x-frame-options']  ?? $headers['X-Frame-Options']  ?? null;
        $csp             = $headers['content-security-policy'] ?? $headers['Content-Security-Policy'] ?? null;
        $xContentType    = $headers['x-content-type-options'] ?? $headers['X-Content-Type-Options'] ?? null;
        $referrerPolicy  = $headers['referrer-policy']  ?? $headers['Referrer-Policy']  ?? null;
        $vary            = $headers['vary']              ?? $headers['Vary']             ?? null;
        $etag            = $headers['etag']              ?? $headers['ETag']             ?? null;
        $lastModified    = $headers['last-modified']     ?? $headers['Last-Modified']    ?? null;

        // SSL info
        $sslInfo = [];
        if ($isHttps) {
            $sslInfo = $this->getSslInfo($finalUrl);
        }

        // Perform checks
        $checks = $this->runChecks([
            'load_time'        => $loadTime,
            'ttfb'             => $ttfb,
            'page_size_kb'     => $pageSizeKb,
            'is_https'         => $isHttps,
            'ssl_verified'     => $this->sslVerified,
            'hsts'             => $hsts,
            'content_encoding' => $contentEncoding,
            'cache_control'    => $cacheControl,
            'x_frame'          => $xFrame,
            'csp'              => $csp,
            'x_content_type'   => $xContentType,
            'referrer_policy'  => $referrerPolicy,
            'etag'             => $etag,
            'redirect_count'   => $redirectCount,
            'http_code'        => $httpCode,
            'ssl_info'         => $sslInfo,
        ]);

        // Recommendations
        $recommendations = $this->buildRecommendations($checks, [
            'load_time'        => $loadTime,
            'ttfb'             => $ttfb,
            'page_size_kb'     => $pageSizeKb,
            'is_https'         => $isHttps,
            'redirect_count'   => $redirectCount,
            'content_encoding' => $contentEncoding,
            'cache_control'    => $cacheControl,
        ]);

        // Score
        ['score' => $score, 'grade' => $grade] = $this->calculateScore($checks, $loadTime, $ttfb, $pageSizeKb);

        return [
            'url'              => $this->url,
            'final_url'        => $finalUrl,
            'http_code'        => $httpCode,
            'is_https'         => $isHttps,
            'ip'               => $primaryIp,
            'load_time'        => $loadTime,
            'ttfb'             => $ttfb,
            'namelookup_time'  => $namelookup,
            'connect_time'     => $connectTime,
            'ssl_time'         => $sslTime,
            'redirect_count'   => $redirectCount,
            'page_size'        => $pageSize,
            'page_size_kb'     => $pageSizeKb,
            'page_size_human'  => $pageSizeHuman,
            'server_header'    => $server,
            'content_type'     => $contentType,
            'content_encoding' => $contentEncoding,
            'cache_control'    => $cacheControl,
            'x_powered_by'     => $xPoweredBy,
            'ssl_info'         => $sslInfo,
            'ssl_verified'     => $this->sslVerified,
            'headers'          => $this->sanitizeHeaders($headers),
            'checks'           => $checks,
            'recommendations'  => $recommendations,
            'score'            => $score,
            'grade'            => $grade,
        ];
    }

    /** SSL errno codes that mean CA bundle / cert chain problem */
    private const SSL_ERRNOS = [
        CURLE_SSL_CACERT,           // 60 — peer cert cannot be authenticated
        CURLE_SSL_CONNECT_ERROR,    // 35 — generic SSL connect error
        CURLE_SSL_PEER_CERTIFICATE, // 51 — remote cert not OK
        60, 51, 35, 77, 58, 59,    // explicit ints as safety net
    ];

    /**
     * Try to find the system CA bundle so cURL can verify SSL certs.
     * Returns the path, or null if nothing found.
     */
    private function findCaBundle(): ?string {
        // 1. PHP ini setting (most reliable)
        $ini = ini_get('curl.cainfo');
        if ($ini && file_exists($ini)) return $ini;

        $ini = ini_get('openssl.cafile');
        if ($ini && file_exists($ini)) return $ini;

        // 2. Common Linux / macOS / Windows paths
        $paths = [
            '/etc/ssl/certs/ca-certificates.crt',       // Debian/Ubuntu
            '/etc/pki/tls/certs/ca-bundle.crt',         // RHEL/CentOS
            '/etc/ssl/ca-bundle.pem',                   // OpenSUSE
            '/etc/ssl/cert.pem',                        // Alpine / macOS
            '/usr/local/share/certs/ca-root-nss.crt',  // FreeBSD
            'C:/Windows/System32/curl-ca-bundle.crt',  // WAMP/XAMPP Windows
            'C:/xampp/apache/bin/curl-ca-bundle.crt',
            'C:/wamp64/bin/php/cacert.pem',
        ];

        foreach ($paths as $p) {
            if (file_exists($p)) return $p;
        }

        return null;
    }

    private function buildCurlHandle(string $url, bool $verifySsl = true): \CurlHandle {
        $ch = curl_init();

        $opts = [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 10,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => $verifySsl,
            CURLOPT_SSL_VERIFYHOST => $verifySsl ? 2 : 0,
            CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; SpeedLens/1.0; +https://speedlens.dev)',
            CURLOPT_ENCODING       => '',
            CURLOPT_HEADERFUNCTION => function ($ch, $header) {
                $len   = strlen($header);
                $parts = explode(':', $header, 2);
                if (count($parts) === 2) {
                    $key = strtolower(trim($parts[0]));
                    $val = trim($parts[1]);
                    $this->headers[$key] = $val;
                }
                return $len;
            },
        ];

        // Attach CA bundle when verifying
        if ($verifySsl) {
            $caBundle = $this->findCaBundle();
            if ($caBundle) {
                $opts[CURLOPT_CAINFO] = $caBundle;
            }
        }

        curl_setopt_array($ch, $opts);
        return $ch;
    }

    private function fetchUrl(string $url): array {
        // ── First attempt: with SSL verification ──────────────────────────
        $this->headers = [];
        $ch    = $this->buildCurlHandle($url, true);
        $body  = curl_exec($ch);
        $info  = curl_getinfo($ch);
        $errno = curl_errno($ch);
        $errmsg = curl_error($ch);
        curl_close($ch);

        $sslVerified = true;

        // ── SSL failure → retry without verification ──────────────────────
        if ($errno !== 0 && in_array($errno, self::SSL_ERRNOS, true)) {
            $this->headers = []; // reset headers collected so far
            $ch2    = $this->buildCurlHandle($url, false);
            $body2  = curl_exec($ch2);
            $info2  = curl_getinfo($ch2);
            $errno2 = curl_errno($ch2);
            $errmsg2 = curl_error($ch2);
            curl_close($ch2);

            if ($errno2 === 0 && (int)$info2['http_code'] > 0) {
                // Succeeded without verification — note it but continue
                $body        = $body2;
                $info        = $info2;
                $errno       = 0;
                $sslVerified = false; // will be flagged in checks
            } else {
                // Both attempts failed
                return ['error' => "SSL error: {$errmsg}. Could not connect even after disabling SSL verification. The server may be down or blocking requests."];
            }
        }

        // ── Other cURL errors ─────────────────────────────────────────────
        if ($errno !== 0) {
            if ($errno === CURLE_COULDNT_RESOLVE_HOST) {
                return ['error' => "Cannot resolve hostname. Please check the URL is correct."];
            }
            if ($errno === CURLE_OPERATION_TIMEDOUT) {
                return ['error' => "Connection timed out. The website took too long to respond (>30s)."];
            }
            if ($errno === CURLE_COULDNT_CONNECT) {
                return ['error' => "Could not connect to the server. The website may be down or blocking requests."];
            }
            return ['error' => "Connection failed: {$errmsg}"];
        }

        $this->httpCode    = (int)($info['http_code'] ?? 0);
        $this->curlInfo    = $info;
        $this->body        = is_string($body) ? $body : '';
        $this->sslVerified = $sslVerified;

        if ($this->httpCode === 0) {
            return ['error' => "No response received from the server."];
        }

        return ['ok' => true];
    }

    private function getSslInfo(string $url): array {
        $parsed = parse_url($url);
        $host   = $parsed['host'] ?? '';
        $port   = $parsed['port'] ?? 443;

        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer'       => false,
                'verify_peer_name'  => false,
            ]
        ]);

        $stream = @stream_socket_client(
            "ssl://{$host}:{$port}",
            $errno, $errstr, 10,
            STREAM_CLIENT_CONNECT,
            $context
        );

        if (!$stream) {
            return [];
        }

        $params = stream_context_get_params($stream);
        $cert   = $params['options']['ssl']['peer_certificate'] ?? null;
        fclose($stream);

        if (!$cert) return [];

        $certInfo = openssl_x509_parse($cert);

        $issuer     = $certInfo['issuer']['O'] ?? ($certInfo['issuer']['CN'] ?? 'Unknown');
        $validTo    = $certInfo['validTo_time_t'] ?? 0;
        $expiryDate = $validTo ? date('d M Y', $validTo) : 'Unknown';
        $daysLeft   = $validTo ? round(($validTo - time()) / 86400) : null;

        return [
            'issuer'    => $issuer,
            'expiry'    => $expiryDate,
            'days_left' => $daysLeft,
            'expired'   => ($daysLeft !== null && $daysLeft < 0),
            'expiring_soon' => ($daysLeft !== null && $daysLeft < 30 && $daysLeft >= 0),
        ];
    }

    private function runChecks(array $data): array {
        $checks = [];

        // Load time
        if ($data['load_time'] <= 1.5) {
            $checks[] = ['name' => 'Page Load Time', 'status' => 'pass', 'description' => 'Excellent! Page loads in under 1.5 seconds.'];
        } elseif ($data['load_time'] <= 3.0) {
            $checks[] = ['name' => 'Page Load Time', 'status' => 'warn', 'description' => "Load time is {$data['load_time']}s. Aim for under 1.5s."];
        } else {
            $checks[] = ['name' => 'Page Load Time', 'status' => 'fail', 'description' => "Slow! Load time is " . round($data['load_time'], 2) . "s. This hurts user experience and SEO."];
        }

        // TTFB
        $ttfbMs = round($data['ttfb'] * 1000);
        if ($data['ttfb'] <= 0.2) {
            $checks[] = ['name' => 'Time to First Byte (TTFB)', 'status' => 'pass', 'description' => "Fast server response at {$ttfbMs}ms."];
        } elseif ($data['ttfb'] <= 0.6) {
            $checks[] = ['name' => 'Time to First Byte (TTFB)', 'status' => 'warn', 'description' => "TTFB is {$ttfbMs}ms. Consider server-side optimizations."];
        } else {
            $checks[] = ['name' => 'Time to First Byte (TTFB)', 'status' => 'fail', 'description' => "Slow TTFB at {$ttfbMs}ms. Server is responding slowly."];
        }

        // Page size
        if ($data['page_size_kb'] <= 500) {
            $checks[] = ['name' => 'Page Size', 'status' => 'pass', 'description' => "Great page size at " . round($data['page_size_kb']) . "KB."];
        } elseif ($data['page_size_kb'] <= 2048) {
            $checks[] = ['name' => 'Page Size', 'status' => 'warn', 'description' => "Page is " . round($data['page_size_kb']) . "KB. Consider optimizing images and assets."];
        } else {
            $checks[] = ['name' => 'Page Size', 'status' => 'fail', 'description' => "Large page at " . round($data['page_size_kb'] / 1024, 1) . "MB. Reduce assets for faster loads."];
        }

        // HTTPS
        if ($data['is_https']) {
            $checks[] = ['name' => 'HTTPS / SSL', 'status' => 'pass', 'description' => 'Site uses HTTPS. Connection is encrypted and secure.'];
        } else {
            $checks[] = ['name' => 'HTTPS / SSL', 'status' => 'fail', 'description' => 'Site is not using HTTPS. This is a security risk and hurts SEO.'];
        }

        // SSL certificate chain verification
        if ($data['is_https'] && isset($data['ssl_verified'])) {
            if (!$data['ssl_verified']) {
                $checks[] = ['name' => 'SSL Certificate Chain', 'status' => 'warn', 'description' => 'SSL certificate could not be verified against trusted CA roots (missing intermediate cert or self-signed). Browsers may show a warning to visitors.'];
            } else {
                $checks[] = ['name' => 'SSL Certificate Chain', 'status' => 'pass', 'description' => 'SSL certificate chain verified successfully against trusted CA roots.'];
            }
        }

        // SSL expiry
        if ($data['is_https'] && !empty($data['ssl_info'])) {
            if (!empty($data['ssl_info']['expired'])) {
                $checks[] = ['name' => 'SSL Certificate Validity', 'status' => 'fail', 'description' => 'SSL certificate has EXPIRED! Renew immediately.'];
            } elseif (!empty($data['ssl_info']['expiring_soon'])) {
                $days = $data['ssl_info']['days_left'];
                $checks[] = ['name' => 'SSL Certificate Validity', 'status' => 'warn', 'description' => "SSL certificate expires in {$days} days. Renew soon."];
            } else {
                $days = $data['ssl_info']['days_left'] ?? '?';
                $checks[] = ['name' => 'SSL Certificate Validity', 'status' => 'pass', 'description' => "SSL certificate is valid ({$days} days remaining)."];
            }
        }

        // GZIP / Brotli
        $enc = strtolower($data['content_encoding'] ?? '');
        if (str_contains($enc, 'br')) {
            $checks[] = ['name' => 'Compression (Brotli)', 'status' => 'pass', 'description' => 'Brotli compression is enabled. Excellent compression ratio.'];
        } elseif (str_contains($enc, 'gzip') || str_contains($enc, 'deflate')) {
            $checks[] = ['name' => 'Compression (GZIP)', 'status' => 'pass', 'description' => 'GZIP compression is enabled. Content is compressed for faster transfer.'];
        } else {
            $checks[] = ['name' => 'Compression', 'status' => 'fail', 'description' => 'No compression detected. Enable GZIP or Brotli to reduce transfer size.'];
        }

        // Cache-Control
        if (!empty($data['cache_control'])) {
            if (str_contains($data['cache_control'], 'no-cache') || str_contains($data['cache_control'], 'no-store')) {
                $checks[] = ['name' => 'Browser Caching', 'status' => 'warn', 'description' => 'Cache-Control is set but prevents caching. Consider caching static assets.'];
            } else {
                $checks[] = ['name' => 'Browser Caching', 'status' => 'pass', 'description' => 'Browser caching is configured: ' . substr($data['cache_control'], 0, 60)];
            }
        } else {
            $checks[] = ['name' => 'Browser Caching', 'status' => 'warn', 'description' => 'No Cache-Control header found. Set caching for static resources to improve repeat visit speed.'];
        }

        // Redirects
        if ($data['redirect_count'] === 0) {
            $checks[] = ['name' => 'Redirect Chain', 'status' => 'pass', 'description' => 'No redirects detected. Direct connection to the server.'];
        } elseif ($data['redirect_count'] === 1) {
            $checks[] = ['name' => 'Redirect Chain', 'status' => 'warn', 'description' => '1 redirect detected. Minimize redirects where possible.'];
        } else {
            $checks[] = ['name' => 'Redirect Chain', 'status' => 'fail', 'description' => "{$data['redirect_count']} redirects detected. Each redirect adds latency."];
        }

        // HTTP status
        if ($data['http_code'] === 200) {
            $checks[] = ['name' => 'HTTP Status Code', 'status' => 'pass', 'description' => 'Server returned 200 OK. Page is accessible.'];
        } elseif ($data['http_code'] >= 300 && $data['http_code'] < 400) {
            $checks[] = ['name' => 'HTTP Status Code', 'status' => 'warn', 'description' => "Status {$data['http_code']}: Redirect response."];
        } elseif ($data['http_code'] >= 400) {
            $checks[] = ['name' => 'HTTP Status Code', 'status' => 'fail', 'description' => "Status {$data['http_code']}: Error response. Check your server configuration."];
        }

        // Security Headers
        if (!empty($data['hsts'])) {
            $checks[] = ['name' => 'HSTS Header', 'status' => 'pass', 'description' => 'Strict-Transport-Security header is set.'];
        } else {
            $checks[] = ['name' => 'HSTS Header', 'status' => 'warn', 'description' => 'HSTS header not found. Add it to enforce HTTPS connections.'];
        }

        if (!empty($data['x_frame'])) {
            $checks[] = ['name' => 'X-Frame-Options', 'status' => 'pass', 'description' => 'Clickjacking protection is enabled.'];
        } else {
            $checks[] = ['name' => 'X-Frame-Options', 'status' => 'warn', 'description' => 'X-Frame-Options header missing. Consider adding it to prevent clickjacking.'];
        }

        if (!empty($data['csp'])) {
            $checks[] = ['name' => 'Content Security Policy', 'status' => 'pass', 'description' => 'CSP header is present.'];
        } else {
            $checks[] = ['name' => 'Content Security Policy', 'status' => 'warn', 'description' => 'No Content-Security-Policy header found. Add CSP to mitigate XSS risks.'];
        }

        if (!empty($data['x_content_type'])) {
            $checks[] = ['name' => 'X-Content-Type-Options', 'status' => 'pass', 'description' => 'MIME sniffing protection is enabled.'];
        } else {
            $checks[] = ['name' => 'X-Content-Type-Options', 'status' => 'warn', 'description' => 'X-Content-Type-Options missing. Add "nosniff" to prevent MIME sniffing attacks.'];
        }

        if (!empty($data['referrer_policy'])) {
            $checks[] = ['name' => 'Referrer Policy', 'status' => 'pass', 'description' => 'Referrer-Policy header is set.'];
        } else {
            $checks[] = ['name' => 'Referrer Policy', 'status' => 'warn', 'description' => 'No Referrer-Policy header. Consider adding it to control referrer information.'];
        }

        return $checks;
    }

    private function buildRecommendations(array $checks, array $data): array {
        $recs = [];

        if ($data['load_time'] > 3.0) {
            $recs[] = ['title' => 'Reduce Total Page Load Time', 'description' => 'Your page takes over 3 seconds to load. Optimize images, minify CSS/JS, use a CDN, and enable server-side caching.', 'impact' => 'high'];
        }

        if ($data['ttfb'] > 0.6) {
            $recs[] = ['title' => 'Improve Server Response Time (TTFB)', 'description' => 'TTFB is over 600ms. Consider upgrading your hosting, using a faster PHP framework, enabling OPcache, or moving to a CDN edge location closer to your users.', 'impact' => 'high'];
        }

        if ($data['page_size_kb'] > 2048) {
            $recs[] = ['title' => 'Reduce Page Weight', 'description' => 'Your page is over 2MB. Compress images (use WebP format), defer non-critical JavaScript, and remove unused CSS.', 'impact' => 'high'];
        }

        if (!$data['is_https']) {
            $recs[] = ['title' => 'Enable HTTPS', 'description' => "Your site is not using HTTPS. Install a free SSL certificate (Let's Encrypt) immediately — it's a Google ranking signal and required for modern browser features.", 'impact' => 'high'];
        }

        if (empty($data['content_encoding'])) {
            $recs[] = ['title' => 'Enable GZIP or Brotli Compression', 'description' => 'Compression reduces HTML/CSS/JS size by 60-80%. Add "AddOutputFilterByType DEFLATE text/html text/css application/javascript" to your .htaccess or enable in nginx.conf.', 'impact' => 'high'];
        }

        if (empty($data['cache_control'])) {
            $recs[] = ['title' => 'Set Browser Caching', 'description' => 'Add Cache-Control headers for static assets. Example: "Cache-Control: max-age=31536000, immutable" for images, CSS, JS files.', 'impact' => 'medium'];
        }

        if ($data['redirect_count'] > 1) {
            $recs[] = ['title' => 'Minimize Redirect Chain', 'description' => "You have {$data['redirect_count']} redirects. Each redirect adds ~100-300ms latency. Update all links to point to the final URL directly.", 'impact' => 'medium'];
        }

        if ($data['load_time'] > 1.5 && $data['load_time'] <= 3.0) {
            $recs[] = ['title' => 'Optimize for Core Web Vitals', 'description' => 'Your load time is acceptable but could be better. Consider lazy-loading images, preloading critical fonts, and using resource hints (preconnect, dns-prefetch).', 'impact' => 'medium'];
        }

        $recs[] = ['title' => 'Use a Content Delivery Network (CDN)', 'description' => 'Serve static assets from a CDN (Cloudflare, BunnyCDN, AWS CloudFront) to reduce latency for users worldwide.', 'impact' => 'medium'];

        $recs[] = ['title' => 'Implement HTTP/2 or HTTP/3', 'description' => 'HTTP/2 multiplexing allows multiple requests over a single connection, significantly improving load time for resource-heavy pages.', 'impact' => 'low'];

        return array_slice($recs, 0, 8); // Max 8 recommendations
    }

    private function calculateScore(array $checks, float $loadTime, float $ttfb, float $pageSizeKb): array {
        $score = 100;
        $passes = 0; $warns = 0; $fails = 0;

        foreach ($checks as $c) {
            if ($c['status'] === 'pass') $passes++;
            if ($c['status'] === 'warn') $warns++;
            if ($c['status'] === 'fail') $fails++;
        }

        $score -= $fails * 8;
        $score -= $warns * 3;

        // Performance penalties
        if ($loadTime > 3) $score -= 15;
        elseif ($loadTime > 1.5) $score -= 7;

        if ($ttfb > 0.6) $score -= 10;
        elseif ($ttfb > 0.2) $score -= 4;

        if ($pageSizeKb > 3000) $score -= 10;
        elseif ($pageSizeKb > 1000) $score -= 4;

        $score = max(0, min(100, $score));

        if ($score >= 90) $grade = 'A';
        elseif ($score >= 75) $grade = 'B';
        elseif ($score >= 60) $grade = 'C';
        elseif ($score >= 45) $grade = 'D';
        else $grade = 'F';

        return ['score' => $score, 'grade' => $grade];
    }

    private function sanitizeHeaders(array $headers): array {
        $important = [
            'server', 'content-type', 'content-encoding', 'content-length',
            'cache-control', 'expires', 'etag', 'last-modified', 'vary',
            'strict-transport-security', 'x-frame-options', 'content-security-policy',
            'x-content-type-options', 'referrer-policy', 'x-powered-by',
            'x-cache', 'cf-ray', 'x-request-id', 'link', 'accept-ranges',
            'permissions-policy', 'cross-origin-resource-policy',
            'cross-origin-opener-policy', 'x-xss-protection'
        ];

        $out = [];
        foreach ($important as $key) {
            if (isset($headers[$key])) {
                $out[$key] = $headers[$key];
            }
        }

        // Add any other headers not in the list
        foreach ($headers as $k => $v) {
            if (!isset($out[$k]) && count($out) < 30) {
                $out[$k] = $v;
            }
        }

        return $out;
    }

    private function humanFilesize(int $bytes): string {
        if ($bytes < 1024) return "{$bytes} B";
        if ($bytes < 1048576) return round($bytes / 1024, 1) . " KB";
        return round($bytes / 1048576, 2) . " MB";
    }
}
