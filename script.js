// SHA-256 Implementation
function sha256(message) {
    const H = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    const K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    function rotr(n, x) {
        return (x >>> n) | (x << (32 - n));
    }

    function ch(x, y, z) {
        return (x & y) ^ (~x & z);
    }

    function maj(x, y, z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    function sigma0(x) {
        return rotr(2, x) ^ rotr(13, x) ^ rotr(22, x);
    }

    function sigma1(x) {
        return rotr(6, x) ^ rotr(11, x) ^ rotr(25, x);
    }

    function gamma0(x) {
        return rotr(7, x) ^ rotr(18, x) ^ (x >>> 3);
    }

    function gamma1(x) {
        return rotr(17, x) ^ rotr(19, x) ^ (x >>> 10);
    }

    const msgBytes = new TextEncoder().encode(message);
    const msgBits = msgBytes.length * 8;
    
    const paddingLength = (448 - (msgBits + 8) % 512 + 512) % 512;
    const totalLength = msgBits + 8 + paddingLength + 64;
    const blocks = new Uint8Array(totalLength / 8);
    
    blocks.set(msgBytes);
    blocks[msgBytes.length] = 0x80;
    
    for (let i = 0; i < 8; i++) {
        blocks[blocks.length - 1 - i] = msgBits >>> (i * 8);
    }

    for (let i = 0; i < blocks.length; i += 64) {
        const W = new Uint32Array(64);
        
        for (let t = 0; t < 16; t++) {
            W[t] = (blocks[i + t * 4] << 24) | 
                   (blocks[i + t * 4 + 1] << 16) | 
                   (blocks[i + t * 4 + 2] << 8) | 
                   blocks[i + t * 4 + 3];
        }
        
        for (let t = 16; t < 64; t++) {
            W[t] = (gamma1(W[t - 2]) + W[t - 7] + gamma0(W[t - 15]) + W[t - 16]) >>> 0;
        }

        let [a, b, c, d, e, f, g, h] = H;

        for (let t = 0; t < 64; t++) {
            const T1 = (h + sigma1(e) + ch(e, f, g) + K[t] + W[t]) >>> 0;
            const T2 = (sigma0(a) + maj(a, b, c)) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + T1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (T1 + T2) >>> 0;
        }

        H[0] = (H[0] + a) >>> 0;
        H[1] = (H[1] + b) >>> 0;
        H[2] = (H[2] + c) >>> 0;
        H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0;
        H[5] = (H[5] + f) >>> 0;
        H[6] = (H[6] + g) >>> 0;
        H[7] = (H[7] + h) >>> 0;
    }

    return H.map(h => h.toString(16).padStart(8, '0')).join('');
}

// DOM Elements
const inputText = document.getElementById('inputText');
const hashBtn = document.getElementById('hashBtn');
const copyBtn = document.getElementById('copyBtn');
const hashOutput = document.getElementById('hashOutput');
const notification = document.getElementById('notification');

// Verification elements
const verifyText = document.getElementById('verifyText');
const verifyHash = document.getElementById('verifyHash');
const verifyBtn = document.getElementById('verifyBtn');
const verifyResult = document.getElementById('verifyResult');

// Hash generation
hashBtn.addEventListener('click', () => {
    const text = inputText.value.trim();
    
    if (!text) {
        hashOutput.innerHTML = '<span class="placeholder">Будь ласка, введіть текст для хешування</span>';
        copyBtn.disabled = true;
        return;
    }

    const hash = sha256(text);
    hashOutput.textContent = hash;
    copyBtn.disabled = false;
});

// Copy hash
copyBtn.addEventListener('click', () => {
    const hash = hashOutput.textContent;
    
    navigator.clipboard.writeText(hash).then(() => {
        showNotification();
    });
});

// Hash verification
verifyBtn.addEventListener('click', () => {
    const text = verifyText.value.trim();
    const expectedHash = verifyHash.value.trim().toLowerCase();
    
    if (!text || !expectedHash) {
        verifyResult.className = 'verify-result error';
        verifyResult.textContent = '⚠️ Будь ласка, заповніть обидва поля';
        return;
    }

    // Validate hash format (64 hex characters)
    if (!/^[a-f0-9]{64}$/i.test(expectedHash)) {
        verifyResult.className = 'verify-result error';
        verifyResult.textContent = '❌ Невірний формат хешу. SHA-256 хеш повинен містити 64 шістнадцяткові символи';
        return;
    }

    const computedHash = sha256(text);
    
    if (computedHash === expectedHash) {
        verifyResult.className = 'verify-result success';
        verifyResult.textContent = '✅ Хеш вірний! Текст відповідає наданому хешу';
    } else {
        verifyResult.className = 'verify-result error';
        verifyResult.textContent = '❌ Хеш невірний! Текст не відповідає наданому хешу';
    }
});

// Keyboard shortcuts
inputText.addEventListener('keypress', (e) => {
    if (e.key === 'Enter' && e.ctrlKey) {
        hashBtn.click();
    }
});

verifyHash.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
        verifyBtn.click();
    }
});

// Notification function
function showNotification() {
    notification.classList.add('show');
    
    setTimeout(() => {
        notification.classList.remove('show');
    }, 2000);
}

// Auto-hash on input
let debounceTimer;
inputText.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
        const text = inputText.value.trim();
        if (text) {
            const hash = sha256(text);
            hashOutput.textContent = hash;
            copyBtn.disabled = false;
        }
    }, 500);
});