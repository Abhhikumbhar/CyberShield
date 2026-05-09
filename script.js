// Matrix Rain Background Animation
const canvas = document.getElementById('matrix-canvas');
const ctx = canvas.getContext('2d');

canvas.width = window.innerWidth;
canvas.height = window.innerHeight;

const katakana = 'アァカサタナハマヤャラワガザダバパイィキシチニヒミリヰギジヂビピウゥクスツヌフムユュルグズブヅプエェケセテネヘメレゲゼデベペオォコソトノホモヨョロゴゾドボポヴッン';
const latin = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const nums = '0123456789';
const alphabet = katakana + latin + nums;

const fontSize = 16;
const columns = canvas.width / fontSize;

const drops = [];
for (let x = 0; x < columns; x++) {
    drops[x] = 1;
}

const drawMatrix = () => {
    ctx.fillStyle = 'rgba(10, 10, 15, 0.05)'; // Fade effect
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.fillStyle = '#0F0'; // Green text
    ctx.font = fontSize + 'px monospace';

    for (let i = 0; i < drops.length; i++) {
        const text = alphabet.charAt(Math.floor(Math.random() * alphabet.length));
        ctx.fillText(text, i * fontSize, drops[i] * fontSize);

        if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
            drops[i] = 0;
        }
        drops[i]++;
    }
};

setInterval(drawMatrix, 30);

window.addEventListener('resize', () => {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
});

// App Logic
const urlInput = document.getElementById('url-input');
const scanBtn = document.getElementById('scan-btn');
const scanRadar = document.getElementById('scan-radar');
const resultsSection = document.getElementById('results-section');
const riskScoreEl = document.getElementById('risk-score');
const riskStatusEl = document.getElementById('risk-status');
const circularProgress = document.querySelector('.circular-progress');
const diagnosticsList = document.getElementById('diagnostics-list');
const aiText = document.getElementById('ai-text');

// Threat detection logic weights
const CHECKS = {
    IP_ADDRESS: { weight: 40, msg: "Raw IP address detected instead of domain name." },
    SUSPICIOUS_TLD: { weight: 30, msg: "Suspicious Top-Level Domain (TLD) detected." },
    LONG_URL: { weight: 15, msg: "Unusually long URL length detected." },
    SPECIAL_CHARS: { weight: 20, msg: "Multiple special characters (@, -, _) found in domain." },
    HTTP_PROTOCOL: { weight: 25, msg: "Insecure HTTP protocol used." },
    SHORTENER: { weight: 35, msg: "URL shortener service detected (hides true destination)." },
    FAKE_BRAND: { weight: 45, msg: "Potential brand spoofing detected in domain name." }
};

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.club', '.online', '.site', '.tk', '.ml'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd'];
const FAKE_BRANDS = ['paypal', 'apple', 'microsoft', 'google', 'amazon', 'bank', 'login', 'secure', 'verify'];

// Typing effect for AI assistant
function typeWriter(text, element, speed = 30) {
    element.innerHTML = '';
    let i = 0;
    
    function type() {
        if (i < text.length) {
            element.innerHTML += text.charAt(i);
            i++;
            setTimeout(type, speed);
        }
    }
    type();
}

function analyzeURL(url) {
    let score = 0;
    let logs = [];
    url = url.toLowerCase();

    try {
        // Basic formatting if missing protocol
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            url = 'https://' + url;
        }
        
        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        const path = urlObj.pathname;

        // 1. IP Address Check
        const ipRegex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
        if (ipRegex.test(domain)) {
            score += CHECKS.IP_ADDRESS.weight;
            logs.push({ check: 'IP_ADDRESS', passed: false });
        } else {
            logs.push({ check: 'IP_ADDRESS', passed: true, msg: "Valid domain name structure." });
        }

        // 2. HTTP Protocol
        if (urlObj.protocol === 'http:') {
            score += CHECKS.HTTP_PROTOCOL.weight;
            logs.push({ check: 'HTTP_PROTOCOL', passed: false });
        } else {
            logs.push({ check: 'HTTP_PROTOCOL', passed: true, msg: "Secure HTTPS protocol detected." });
        }

        // 3. Suspicious TLD
        const hasSuspiciousTLD = SUSPICIOUS_TLDS.some(tld => domain.endsWith(tld));
        if (hasSuspiciousTLD) {
            score += CHECKS.SUSPICIOUS_TLD.weight;
            logs.push({ check: 'SUSPICIOUS_TLD', passed: false });
        } else {
            logs.push({ check: 'SUSPICIOUS_TLD', passed: true, msg: "Standard Top-Level Domain." });
        }

        // 4. URL Shortener
        const isShortener = SHORTENERS.some(short => domain.includes(short));
        if (isShortener) {
            score += CHECKS.SHORTENER.weight;
            logs.push({ check: 'SHORTENER', passed: false });
        } else {
            logs.push({ check: 'SHORTENER', passed: true, msg: "No URL shortener detected." });
        }

        // 5. Special Characters in Domain (Typosquatting indicator)
        const specialCharCount = (domain.match(/-/g) || []).length;
        if (specialCharCount > 1 || domain.includes('@')) {
            score += CHECKS.SPECIAL_CHARS.weight;
            logs.push({ check: 'SPECIAL_CHARS', passed: false });
        } else {
            logs.push({ check: 'SPECIAL_CHARS', passed: true, msg: "Normal character distribution in domain." });
        }

        // 6. Fake Brand Keywords
        const containsBrand = FAKE_BRANDS.some(brand => url.includes(brand) && !domain.endsWith(brand + '.com'));
        if (containsBrand) {
            score += CHECKS.FAKE_BRAND.weight;
            logs.push({ check: 'FAKE_BRAND', passed: false });
        } else {
            logs.push({ check: 'FAKE_BRAND', passed: true, msg: "No obvious brand spoofing detected." });
        }

        // 7. URL Length
        if (url.length > 75) {
            score += CHECKS.LONG_URL.weight;
            logs.push({ check: 'LONG_URL', passed: false });
        } else {
            logs.push({ check: 'LONG_URL', passed: true, msg: "Optimal URL length." });
        }

    } catch (e) {
        // Invalid URL construction
        score = 100;
        logs.push({ check: 'INVALID', passed: false, msg: "CRITICAL: Malformed or unparseable URL structure." });
    }

    // Cap score at 99 for realism (never 100% sure unless it's a known bad DB match)
    return {
        score: Math.min(score, 99),
        logs: logs
    };
}

function displayResults(result, url) {
    scanRadar.classList.add('hidden');
    resultsSection.classList.remove('hidden');

    // Animate score counter
    let currentScore = 0;
    const targetScore = result.score;
    const duration = 1500; // ms
    const interval = 20;
    const steps = duration / interval;
    const increment = targetScore / steps;

    // Determine color based on final score
    let colorVar, statusText, statusClass, aiMessage;
    
    if (targetScore < 20) {
        colorVar = 'var(--safe)';
        statusText = 'SAFE';
        statusClass = 'status-safe';
        aiMessage = `Analysis complete for ${url}. The neural net confirms this URL exhibits standard safety parameters. No immediate threats detected. Proceed with normal caution.`;
    } else if (targetScore < 60) {
        colorVar = 'var(--warning)';
        statusText = 'WARNING';
        statusClass = 'status-warning';
        aiMessage = `Caution advised. Analysis of ${url} reveals anomalous patterns often associated with low-tier deception tactics. Verification of sender identity is recommended before proceeding.`;
    } else {
        colorVar = 'var(--danger)';
        statusText = 'DANGEROUS';
        statusClass = 'status-danger';
        aiMessage = `[CRITICAL ALERT] Immediate termination of interaction recommended! ${url} exhibits strong signatures of a malicious phishing vector designed for credential harvesting.`;
    }

    typeWriter(aiMessage, aiText, 25);

    const timer = setInterval(() => {
        currentScore += increment;
        if (currentScore >= targetScore) {
            currentScore = targetScore;
            clearInterval(timer);
            
            // Set final status
            riskStatusEl.textContent = statusText;
            riskStatusEl.className = statusClass;
            
            // Render diagnostics after counter finishes
            renderDiagnostics(result.logs);
        }
        
        riskScoreEl.textContent = Math.round(currentScore) + '%';
        // Update circle gradient
        circularProgress.style.background = `conic-gradient(${colorVar} ${currentScore * 3.6}deg, rgba(255,255,255,0.05) 0deg)`;
        riskScoreEl.style.color = colorVar;
        
    }, interval);
}

function renderDiagnostics(logs) {
    diagnosticsList.innerHTML = '';
    
    logs.forEach((log, index) => {
        setTimeout(() => {
            const li = document.createElement('li');
            
            if (log.passed) {
                li.className = 'diag-pass';
                li.innerHTML = `<i class="fa-solid fa-check-circle"></i> <span>${log.msg}</span>`;
            } else {
                li.className = log.check === 'INVALID' ? 'diag-fail' : (CHECKS[log.check].weight >= 30 ? 'diag-fail' : 'diag-warn');
                const icon = li.className === 'diag-fail' ? 'fa-triangle-exclamation' : 'fa-circle-exclamation';
                const msg = log.msg || CHECKS[log.check].msg;
                li.innerHTML = `<i class="fa-solid ${icon}"></i> <span>${msg}</span>`;
            }
            
            diagnosticsList.appendChild(li);
        }, index * 300); // Stagger animation
    });
}

scanBtn.addEventListener('click', () => {
    const url = urlInput.value.trim();
    
    if (!url) {
        typeWriter("ERROR: Input required. Please provide a target URL for analysis.", aiText);
        return;
    }

    // Reset UI
    resultsSection.classList.add('hidden');
    scanRadar.classList.remove('hidden');
    riskScoreEl.textContent = '0%';
    riskStatusEl.textContent = '...';
    circularProgress.style.background = `conic-gradient(var(--text-main) 0deg, rgba(255,255,255,0.05) 0deg)`;
    diagnosticsList.innerHTML = '';
    
    typeWriter("Initiating deep packet inspection and neural heuristic analysis...", aiText);

    // Simulate scanning delay
    setTimeout(() => {
        const result = analyzeURL(url);
        displayResults(result, url);
    }, 2500);
});

// Handle Enter key
urlInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
        scanBtn.click();
    }
});

// Initialize with a greeting
setTimeout(() => {
    typeWriter("CYBER SHIELD AI initialized. Awaiting target URL for threat analysis.", aiText, 40);
}, 1000);

// Threat Ticker dynamic content update
const tickerText = document.getElementById('threat-ticker');
const threats = [
    "[SYS_ALERT] Brute force attack detected on sector 7G...",
    "[INFO] Malware signature database updated to v4.9.2...",
    "[WARN] New phishing campaign targeting banking sector...",
    "[ALERT] Anomalous outbound traffic blocked on node Alpha...",
    "[SEC] Zero-day vulnerability patched in core routing module..."
];

setInterval(() => {
    // Randomize ticker text occasionally to make it feel alive
    if (Math.random() > 0.7) {
        const shuffled = threats.sort(() => 0.5 - Math.random());
        tickerText.innerHTML = shuffled.join(" &nbsp;&nbsp;&nbsp;|&nbsp;&nbsp;&nbsp; ") + " &nbsp;&nbsp;&nbsp;|&nbsp;&nbsp;&nbsp; " + shuffled.join(" &nbsp;&nbsp;&nbsp;|&nbsp;&nbsp;&nbsp; ");
    }
}, 20000);
