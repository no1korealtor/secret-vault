/**
 * Secret Vault v2.0 Core Logic
 * - Web Crypto API (PBKDF2-SHA256 + AES-GCM 256-bit)
 * - Zero-knowledge local encrypted storage with backward-compatible v1/v2 backup format
 * - Multi-level credentials + Offset Caesar cipher for digits (Modulo 10 shift)
 * - Live Offset (+N) change & Master Password re-encryption with fresh Salt
 * - Auto-lock timer, clipboard auto-clear, per-item peek, category/favorite filters
 */

const STORAGE_KEY = 'secret_vault_encrypted_data';
const SALT_KEY = 'secret_vault_salt';
const META_KEY = 'secret_vault_meta';
const IV_LENGTH = 12;
const LEGACY_ITERATIONS = 100000;
const CURRENT_ITERATIONS = 310000;
const CLIPBOARD_CLEAR_MS = 30000;

const appState = {
    masterKey: null,
    kdfIterations: CURRENT_ITERATIONS,
    secretOffset: 3,
    vaultItems: [],
    isShiftRevealed: false,
    revealedItemIds: new Set(),
    activeCategory: '전체',
    settings: {
        autoLockMinutes: 5,
        clipboardAutoClear: true
    }
};

let toastTimer = null;
let autoLockTimer = null;
let clipboardClearTimer = null;
let lastActivityTimestamp = 0;

// --- 암호화 및 유틸리티 (Web Crypto API) ---

async function deriveKey(password, salt, iterations = CURRENT_ITERATIONS) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        enc.encode(password),
        { name: 'PBKDF2' },
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt,
            iterations,
            hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function encryptData(dataObj, key) {
    const enc = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encryptedContent = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        enc.encode(JSON.stringify(dataObj))
    );

    return {
        iv: Array.from(iv),
        ciphertext: Array.from(new Uint8Array(encryptedContent))
    };
}

async function decryptData(encryptedPackage, key) {
    const iv = new Uint8Array(encryptedPackage.iv);
    const ciphertext = new Uint8Array(encryptedPackage.ciphertext);

    const decryptedContent = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        key,
        ciphertext
    );
    const dec = new TextDecoder();
    return JSON.parse(dec.decode(decryptedContent));
}

function getStoredIterations() {
    try {
        const metaRaw = localStorage.getItem(META_KEY);
        if (metaRaw) {
            const meta = JSON.parse(metaRaw);
            if (typeof meta.iterations === 'number' && meta.iterations >= 10000) {
                return meta.iterations;
            }
        }
    } catch (_) {
        // Fallback to legacy
    }
    return LEGACY_ITERATIONS;
}

// --- 숫자 오프셋(Shift) 처리 (0~9 모듈로 10 회전) ---

function shiftNumbers(str, offset) {
    if (!str || !offset) return str || '';
    return str.replace(/[0-9]/g, (digit) => {
        let shifted = (parseInt(digit, 10) + offset) % 10;
        if (shifted < 0) shifted += 10;
        return shifted.toString();
    });
}

// --- 비밀번호 강도 측정 및 암호 생성기 ---

function evaluatePasswordStrength(pw) {
    if (!pw) return { score: 0, label: '비밀번호를 입력하세요', color: '#475569', width: '0%' };
    let score = 0;
    if (pw.length >= 6) score += 1;
    if (pw.length >= 10) score += 1;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1;
    if (/[0-9]/.test(pw)) score += 1;
    if (/[^a-zA-Z0-9]/.test(pw)) score += 1;

    if (pw.length < 4 || score <= 1) {
        return { score, label: '매우 약함 (최소 6자 이상 권장)', color: '#ef4444', width: '25%' };
    }
    if (score === 2) {
        return { score, label: '보통 (숫자·특수문자 추가 권장)', color: '#f59e0b', width: '50%' };
    }
    if (score === 3 || score === 4) {
        return { score, label: '강함', color: '#3b82f6', width: '78%' };
    }
    return { score, label: '매우 안전함', color: '#10b981', width: '100%' };
}

function updateStrengthMeter(pw, fillId, textId) {
    const fill = document.getElementById(fillId);
    const text = document.getElementById(textId);
    if (!fill || !text) return;
    const res = evaluatePasswordStrength(pw);
    fill.style.width = res.width;
    fill.style.backgroundColor = res.color;
    text.textContent = res.label;
    text.style.color = pw ? res.color : 'var(--text-muted)';
}

function generateStrongPassword(length = 16) {
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const symbols = '!@#$%^&*-_+=?';
    const all = upper + lower + digits + symbols;

    const getRand = (max) => {
        const arr = new Uint32Array(1);
        crypto.getRandomValues(arr);
        return arr[0] % max;
    };

    const chars = [
        upper[getRand(upper.length)],
        lower[getRand(lower.length)],
        digits[getRand(digits.length)],
        symbols[getRand(symbols.length)]
    ];
    for (let i = chars.length; i < length; i++) {
        chars.push(all[getRand(all.length)]);
    }
    // Fisher-Yates shuffle
    for (let i = chars.length - 1; i > 0; i--) {
        const j = getRand(i + 1);
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
}

function sanitizeHttpUrl(url) {
    if (!url) return null;
    try {
        const parsed = new URL(url);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            return parsed.href;
        }
    } catch (_) {
        return null;
    }
    return null;
}

// --- 초기화 및 이벤트 바인딩 ---

document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    checkInitialState();
    registerServiceWorker();
});

function registerServiceWorker() {
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
        navigator.serviceWorker.register('./sw.js').catch((err) => {
            console.warn('Service Worker 등록 건너뜀:', err);
        });
    }
}

function bindEvents() {
    // 인증 폼
    document.getElementById('authForm').addEventListener('submit', handleAuthSubmit);

    // 마스터 비밀번호 강도 실시간 체크 (최초 생성 & 변경)
    document.getElementById('masterPw').addEventListener('input', (e) => {
        hideError('authError');
        if (!localStorage.getItem(STORAGE_KEY)) {
            updateStrengthMeter(e.target.value, 'createStrengthFill', 'createStrengthText');
        }
    });
    document.getElementById('newMasterPw').addEventListener('input', (e) => {
        hideError('changePwError');
        updateStrengthMeter(e.target.value, 'changeStrengthFill', 'changeStrengthText');
    });

    // 비밀번호 표시 토글 버튼 전체
    document.querySelectorAll('.btn-toggle-pw').forEach((btn) => {
        btn.addEventListener('click', () => {
            const input = document.getElementById(btn.dataset.target);
            if (!input) return;
            const isHidden = input.type === 'password';
            input.type = isHidden ? 'text' : 'password';
            btn.textContent = isHidden ? '🙈' : '👁️';
        });
    });

    // 초기 생성 오프셋 슬라이더
    document.getElementById('secretOffset').addEventListener('input', (e) => {
        updateOffsetDisplay(e.target.value);
    });

    // 잠금 화면 복원 / 초기화
    document.getElementById('btnRestoreLock').addEventListener('click', triggerRestore);
    document.getElementById('btnResetLock').addEventListener('click', handleResetVault);
    document.getElementById('restoreFileInput').addEventListener('change', handleFileRestore);

    // 대시보드 상단 액션
    document.getElementById('btnOpenSettings').addEventListener('click', () => openSettingsModal('offsetTab'));
    document.getElementById('btnQuickOffset').addEventListener('click', () => openSettingsModal('offsetTab'));
    document.getElementById('btnExportHeader').addEventListener('click', exportBackup);
    document.getElementById('btnLockHeader').addEventListener('click', () => lockVault('금고가 안전하게 잠겼습니다.'));
    document.getElementById('btnAddItem').addEventListener('click', openItemModal);

    // 검색 및 지우기
    const searchInput = document.getElementById('searchInput');
    const clearBtn = document.getElementById('btnClearSearch');
    searchInput.addEventListener('input', () => {
        clearBtn.style.display = searchInput.value ? 'block' : 'none';
        renderVaultList();
    });
    clearBtn.addEventListener('click', () => {
        searchInput.value = '';
        clearBtn.style.display = 'none';
        renderVaultList();
        searchInput.focus();
    });

    // 카테고리 필터 칩
    document.getElementById('categoryChips').addEventListener('click', (e) => {
        const chip = e.target.closest('.chip');
        if (!chip) return;
        document.querySelectorAll('#categoryChips .chip').forEach((c) => c.classList.remove('active'));
        chip.classList.add('active');
        appState.activeCategory = chip.dataset.category;
        renderVaultList();
    });

    // 전체 시프트 원본 토글
    document.getElementById('toggleRealValBtn').addEventListener('click', toggleShiftRevealed);

    // 계정 등록/수정 모달
    document.getElementById('itemForm').addEventListener('submit', saveVaultItem);
    document.getElementById('btnAddLevel').addEventListener('click', () => addSecretLevelField('', ''));

    // 설정 모달 탭 전환
    document.querySelectorAll('.settings-tab').forEach((tabBtn) => {
        tabBtn.addEventListener('click', () => switchSettingsTab(tabBtn.dataset.tab));
    });

    // 설정 - 숫자 오프셋 변경
    document.getElementById('settingsOffsetSlider').addEventListener('input', (e) => {
        updateSettingsOffsetPreview(e.target.value);
    });
    document.getElementById('btnSaveOffset').addEventListener('click', handleSaveOffset);

    // 설정 - 마스터 비밀번호 변경
    document.getElementById('changeMasterPwForm').addEventListener('submit', handleChangeMasterPassword);

    // 설정 - 자동 잠금 및 클립보드 설정
    document.getElementById('autoLockSelect').addEventListener('change', handleSecurityPreferenceChange);
    document.getElementById('clipboardClearToggle').addEventListener('change', handleSecurityPreferenceChange);
    document.getElementById('btnSettingsExport').addEventListener('click', exportBackup);
    document.getElementById('btnSettingsRestore').addEventListener('click', triggerRestore);
    document.getElementById('btnSettingsReset').addEventListener('click', handleResetVault);

    // 모달 닫기 (버튼 / 배경 클릭 / ESC 키)
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
        btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
    });
    document.querySelectorAll('.modal-overlay').forEach((overlay) => {
        overlay.addEventListener('click', (e) => {
            if (e.target === overlay) closeModal(overlay.id);
        });
    });
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeModal('itemModal');
            closeModal('settingsModal');
        }
    });

    // 비활동 자동 잠금 감지
    ['click', 'keydown', 'touchstart', 'mousemove'].forEach((evt) => {
        document.addEventListener(evt, onUserActivity, { passive: true });
    });
}

function checkInitialState() {
    const hasData = Boolean(localStorage.getItem(STORAGE_KEY));
    const confirmGroup = document.getElementById('confirmPwGroup');
    const strengthWrap = document.getElementById('createStrengthWrap');
    const initialOffsetCard = document.getElementById('initialOffsetCard');
    const resetLockBtn = document.getElementById('btnResetLock');
    const lockTitle = document.getElementById('lockTitle');
    const lockDesc = document.getElementById('lockDesc');
    const unlockBtn = document.getElementById('btnUnlock');
    const masterPwInput = document.getElementById('masterPw');

    hideError('authError');

    if (!hasData) {
        lockTitle.textContent = '나만의 시크릿 금고 만들기';
        lockDesc.textContent = '서버로 전송되지 않으므로 마스터 비밀번호를 반드시 기억해 주세요!';
        confirmGroup.style.display = 'block';
        strengthWrap.style.display = 'block';
        initialOffsetCard.style.display = 'block';
        resetLockBtn.style.display = 'none';
        unlockBtn.textContent = '금고 생성 및 열기 🚀';
        masterPwInput.autocomplete = 'new-password';
        updateOffsetDisplay(document.getElementById('secretOffset').value);
        updateStrengthMeter(masterPwInput.value, 'createStrengthFill', 'createStrengthText');
    } else {
        lockTitle.textContent = '시크릿 볼트 잠김';
        lockDesc.textContent = '마스터 비밀번호를 입력해 로컬 암호화 데이터를 복호화합니다.';
        confirmGroup.style.display = 'none';
        strengthWrap.style.display = 'none';
        initialOffsetCard.style.display = 'none';
        resetLockBtn.style.display = 'inline-block';
        unlockBtn.textContent = '금고 열기 🔓';
        masterPwInput.autocomplete = 'current-password';
    }
}

function updateOffsetDisplay(val) {
    const offset = parseInt(val, 10);
    const badge = document.getElementById('offsetBadge');
    const previewVal = document.getElementById('offsetPreviewVal');
    const previewNote = document.getElementById('offsetPreviewNote');

    if (offset === 0) {
        badge.textContent = '꺼짐 (0)';
        badge.classList.add('off');
        previewVal.textContent = '1234';
        previewNote.textContent = '(원본 그대로 표시)';
    } else {
        badge.textContent = `+${offset}`;
        badge.classList.remove('off');
        previewVal.textContent = shiftNumbers('1234', offset);
        previewNote.textContent = '(남이 봐도 모름)';
    }
}

function showError(elId, msg) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.textContent = msg;
    el.style.display = 'block';
}

function hideError(elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.textContent = '';
    el.style.display = 'none';
}

// --- 인증 및 금고 언락 ---

async function handleAuthSubmit(e) {
    e.preventDefault();
    hideError('authError');

    const pwInput = document.getElementById('masterPw');
    const pw = pwInput.value;
    const offset = parseInt(document.getElementById('secretOffset').value, 10);
    const hasData = Boolean(localStorage.getItem(STORAGE_KEY));
    const unlockBtn = document.getElementById('btnUnlock');

    if (!pw) {
        showError('authError', '마스터 비밀번호를 입력해주세요.');
        pwInput.focus();
        return;
    }

    const prevBtnText = unlockBtn.textContent;
    unlockBtn.disabled = true;
    unlockBtn.textContent = '암호화 키 계산 중...';

    try {
        if (!hasData) {
            const pwConfirm = document.getElementById('masterPwConfirm').value;
            if (pw.length < 4) {
                showError('authError', '안전을 위해 마스터 비밀번호는 최소 4자 이상 입력해주세요.');
                return;
            }
            if (pw !== pwConfirm) {
                showError('authError', '마스터 비밀번호 확인이 일치하지 않습니다.');
                return;
            }

            const salt = crypto.getRandomValues(new Uint8Array(16));
            const key = await deriveKey(pw, salt, CURRENT_ITERATIONS);

            localStorage.setItem(SALT_KEY, JSON.stringify(Array.from(salt)));
            localStorage.setItem(META_KEY, JSON.stringify({ version: 2, iterations: CURRENT_ITERATIONS }));

            appState.masterKey = key;
            appState.kdfIterations = CURRENT_ITERATIONS;
            appState.secretOffset = offset;
            appState.vaultItems = getSampleVaultItems();
            appState.settings = { autoLockMinutes: 5, clipboardAutoClear: true };

            await saveToLocalStorage();
            pwInput.value = '';
            document.getElementById('masterPwConfirm').value = '';
            enterVaultScreen();
            showToast('시크릿 금고가 생성되었습니다!', 'success');
        } else {
            const saltArr = JSON.parse(localStorage.getItem(SALT_KEY));
            const salt = new Uint8Array(saltArr);
            const iterations = getStoredIterations();
            const key = await deriveKey(pw, salt, iterations);

            const encryptedPackage = JSON.parse(localStorage.getItem(STORAGE_KEY));
            const decryptedPayload = await decryptData(encryptedPackage, key);

            appState.masterKey = key;
            appState.kdfIterations = iterations;
            appState.secretOffset = typeof decryptedPayload.offset === 'number' ? decryptedPayload.offset : 3;
            appState.vaultItems = Array.isArray(decryptedPayload.items) ? decryptedPayload.items : [];
            appState.settings = {
                autoLockMinutes: decryptedPayload.settings?.autoLockMinutes ?? 5,
                clipboardAutoClear: decryptedPayload.settings?.clipboardAutoClear ?? true
            };

            pwInput.value = '';
            enterVaultScreen();
        }
    } catch (err) {
        if (err?.name !== 'OperationError') {
            console.error(err);
        }
        showError('authError', '마스터 비밀번호가 올바르지 않거나 데이터가 손상되었습니다.');
        pwInput.select();
    } finally {
        unlockBtn.disabled = false;
        unlockBtn.textContent = prevBtnText;
    }
}

function enterVaultScreen() {
    document.getElementById('lockScreen').classList.remove('active');
    document.getElementById('vaultScreen').classList.add('active');
    appState.isShiftRevealed = false;
    appState.revealedItemIds.clear();
    appState.activeCategory = '전체';
    document.querySelectorAll('#categoryChips .chip').forEach((c) => {
        c.classList.toggle('active', c.dataset.category === '전체');
    });
    document.getElementById('searchInput').value = '';
    document.getElementById('btnClearSearch').style.display = 'none';

    updateShiftToolbarUI();
    renderVaultList();
    resetAutoLockTimer();
}

function lockVault(reasonMsg = '') {
    appState.masterKey = null;
    appState.vaultItems = [];
    appState.isShiftRevealed = false;
    appState.revealedItemIds.clear();
    clearAutoLockTimer();

    closeModal('itemModal');
    closeModal('settingsModal');

    document.getElementById('vaultList').innerHTML = '';
    document.getElementById('masterPw').value = '';
    document.getElementById('masterPwConfirm').value = '';
    document.getElementById('vaultScreen').classList.remove('active');
    document.getElementById('lockScreen').classList.add('active');

    checkInitialState();
    if (reasonMsg) showToast(reasonMsg, 'warn');
}

// --- 비활동 자동 잠금 ---

function onUserActivity() {
    if (!appState.masterKey) return;
    const now = Date.now();
    if (now - lastActivityTimestamp < 1500) return;
    lastActivityTimestamp = now;
    resetAutoLockTimer();
}

function resetAutoLockTimer() {
    clearAutoLockTimer();
    const mins = Number(appState.settings.autoLockMinutes);
    if (!appState.masterKey || !mins || mins <= 0) return;
    autoLockTimer = setTimeout(() => {
        lockVault(`${mins}분간 활동이 없어 금고가 자동 잠금되었습니다.`);
    }, mins * 60 * 1000);
}

function clearAutoLockTimer() {
    if (autoLockTimer) {
        clearTimeout(autoLockTimer);
        autoLockTimer = null;
    }
}

// --- 볼트 데이터 영구 저장 ---

async function saveToLocalStorage() {
    if (!appState.masterKey) return;
    const payload = {
        version: 2,
        offset: appState.secretOffset,
        settings: appState.settings,
        items: appState.vaultItems,
        updatedAt: new Date().toISOString()
    };
    const encrypted = await encryptData(payload, appState.masterKey);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(encrypted));
}

// --- 시프트 툴바 및 볼트 목록 렌더링 (안전한 DOM API) ---

function updateShiftToolbarUI() {
    const toolbar = document.getElementById('shiftToolbar');
    const statusText = document.getElementById('shiftStatusText');
    const toggleBtn = document.getElementById('toggleRealValBtn');

    if (appState.secretOffset === 0) {
        toolbar.classList.add('shift-off');
        statusText.innerHTML = '숫자 시프트: <strong>꺼짐 (원본 표시)</strong>';
        toggleBtn.style.display = 'none';
    } else {
        toolbar.classList.remove('shift-off');
        statusText.innerHTML = `숫자 시프트 적용 중: <strong>+${appState.secretOffset}</strong>`;
        toggleBtn.style.display = 'inline-block';
        if (appState.isShiftRevealed) {
            toggleBtn.textContent = '🛡️ 다시 숨기기 (+N)';
            toggleBtn.classList.add('revealed');
        } else {
            toggleBtn.textContent = '👁️ 전체 원본 보기';
            toggleBtn.classList.remove('revealed');
        }
    }
}

function toggleShiftRevealed() {
    appState.isShiftRevealed = !appState.isShiftRevealed;
    if (!appState.isShiftRevealed) {
        appState.revealedItemIds.clear();
    }
    updateShiftToolbarUI();
    renderVaultList();
}

function renderVaultList() {
    const listEl = document.getElementById('vaultList');
    const countBadge = document.getElementById('vaultCountBadge');
    const q = document.getElementById('searchInput').value.trim().toLowerCase();

    countBadge.textContent = `${appState.vaultItems.length}개 보관 중`;
    listEl.innerHTML = '';

    const filtered = appState.vaultItems
        .filter((item) => {
            if (appState.activeCategory === '즐겨찾기' && !item.favorite) return false;
            if (
                appState.activeCategory !== '전체' &&
                appState.activeCategory !== '즐겨찾기' &&
                (item.category || '기타') !== appState.activeCategory
            ) {
                return false;
            }
            if (!q) return true;
            const inLevels = (item.levels || []).some((l) => (l.name || '').toLowerCase().includes(q));
            return (
                (item.siteName && item.siteName.toLowerCase().includes(q)) ||
                (item.username && item.username.toLowerCase().includes(q)) ||
                (item.notes && item.notes.toLowerCase().includes(q)) ||
                (item.category && item.category.toLowerCase().includes(q)) ||
                inLevels
            );
        })
        .sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)));

    if (filtered.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'empty-state';
        empty.textContent = q || appState.activeCategory !== '전체'
            ? '조건에 맞는 계정이 없습니다.'
            : '보관된 계정이 없습니다. 오른쪽 위 "+ 추가" 버튼을 눌러 첫 계정을 등록해보세요!';
        listEl.appendChild(empty);
        return;
    }

    const fragment = document.createDocumentFragment();
    filtered.forEach((item) => fragment.appendChild(createVaultCard(item)));
    listEl.appendChild(fragment);
}

function createVaultCard(item) {
    const card = document.createElement('article');
    card.className = `vault-item${item.favorite ? ' favorite' : ''}`;

    const isItemRevealed = appState.secretOffset === 0 || appState.isShiftRevealed || appState.revealedItemIds.has(item.id);

    // 상단 메타 영역
    const top = document.createElement('div');
    top.className = 'item-top';

    const meta = document.createElement('div');
    meta.className = 'item-meta';

    const titleRow = document.createElement('div');
    titleRow.className = 'item-title-row';

    const title = document.createElement('h3');
    title.textContent = item.siteName;
    titleRow.appendChild(title);

    if (item.category) {
        const catBadge = document.createElement('span');
        catBadge.className = 'cat-badge';
        catBadge.textContent = item.category;
        titleRow.appendChild(catBadge);
    }

    const safeUrl = sanitizeHttpUrl(item.siteUrl);
    if (safeUrl) {
        const link = document.createElement('a');
        link.href = safeUrl;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.className = 'url';
        link.textContent = '🔗 열기';
        titleRow.appendChild(link);
    }

    meta.appendChild(titleRow);

    if (item.username) {
        const userRow = document.createElement('div');
        userRow.className = 'item-user-row';
        const label = document.createElement('span');
        label.textContent = 'ID:';
        const strong = document.createElement('strong');
        strong.textContent = item.username;
        const copyIdBtn = document.createElement('button');
        copyIdBtn.type = 'button';
        copyIdBtn.className = 'btn-copy';
        copyIdBtn.title = '아이디 복사';
        copyIdBtn.textContent = '📋';
        copyIdBtn.addEventListener('click', () => copyToClipboard(item.username, '아이디 복사 완료!', false));
        userRow.append(label, strong, copyIdBtn);
        meta.appendChild(userRow);
    }

    // 상단 액션 버튼들
    const btns = document.createElement('div');
    btns.className = 'item-btns';

    if (appState.secretOffset > 0 && !appState.isShiftRevealed) {
        const peekBtn = document.createElement('button');
        peekBtn.type = 'button';
        peekBtn.className = `btn-small${isItemRevealed ? ' active-peek' : ''}`;
        peekBtn.title = isItemRevealed ? '이 항목 다시 시프트 숨김' : '이 항목만 원본 보기';
        peekBtn.textContent = isItemRevealed ? '🙈' : '👁️';
        peekBtn.addEventListener('click', () => {
            if (appState.revealedItemIds.has(item.id)) {
                appState.revealedItemIds.delete(item.id);
            } else {
                appState.revealedItemIds.add(item.id);
            }
            renderVaultList();
        });
        btns.appendChild(peekBtn);
    }

    const favBtn = document.createElement('button');
    favBtn.type = 'button';
    favBtn.className = `btn-small${item.favorite ? ' fav-on' : ''}`;
    favBtn.title = item.favorite ? '즐겨찾기 해제' : '즐겨찾기 추가';
    favBtn.textContent = item.favorite ? '★' : '☆';
    favBtn.addEventListener('click', () => toggleFavorite(item.id));

    const editBtn = document.createElement('button');
    editBtn.type = 'button';
    editBtn.className = 'btn-small';
    editBtn.textContent = '수정';
    editBtn.addEventListener('click', () => openEditItemModal(item.id));

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-small btn-del';
    delBtn.textContent = '삭제';
    delBtn.addEventListener('click', () => deleteVaultItem(item.id));

    btns.append(favBtn, editBtn, delBtn);
    top.append(meta, btns);
    card.appendChild(top);

    // 다단계 비밀번호 목록
    if (Array.isArray(item.levels) && item.levels.length > 0) {
        const levelList = document.createElement('div');
        levelList.className = 'level-list';

        item.levels.forEach((lvl, idx) => {
            const rawVal = lvl.value || '';
            const hasDigit = /[0-9]/.test(rawVal);
            const isShifted = !isItemRevealed && appState.secretOffset > 0 && hasDigit;
            const displayVal = isShifted ? shiftNumbers(rawVal, appState.secretOffset) : rawVal;

            const row = document.createElement('div');
            row.className = 'level-row';

            const lvlTitle = document.createElement('span');
            lvlTitle.className = 'level-title';
            lvlTitle.textContent = lvl.name || `${idx + 1}차 암호`;

            const valWrap = document.createElement('div');
            valWrap.className = 'level-val-wrap';

            const valSpan = document.createElement('span');
            valSpan.className = `secret-value${isShifted ? ' shifted' : ''}`;
            valSpan.title = isShifted ? `숫자에 +${appState.secretOffset} 시프트 난독화 적용됨` : '원본 암호';
            valSpan.textContent = displayVal;

            const copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.className = 'btn-copy';
            copyBtn.title = '원본 암호 클립보드 복사';
            copyBtn.textContent = '📋';
            copyBtn.addEventListener('click', () => {
                copyToClipboard(rawVal, `${lvl.name || '암호'} 원본 복사 완료!`, true);
            });

            valWrap.append(valSpan, copyBtn);
            row.append(lvlTitle, valWrap);
            levelList.appendChild(row);
        });

        card.appendChild(levelList);
    }

    if (item.notes) {
        const notesEl = document.createElement('div');
        notesEl.className = 'item-notes';
        notesEl.textContent = `📝 ${item.notes}`;
        card.appendChild(notesEl);
    }

    return card;
}

async function toggleFavorite(id) {
    const item = appState.vaultItems.find((it) => it.id === id);
    if (!item) return;
    item.favorite = !item.favorite;
    await saveToLocalStorage();
    renderVaultList();
}

// --- 계정 등록/수정 모달 ---

function openItemModal() {
    document.getElementById('modalTitle').textContent = '새 계정 등록';
    document.getElementById('itemId').value = '';
    document.getElementById('siteName').value = '';
    document.getElementById('itemCategory').value = '포털';
    document.getElementById('siteUrl').value = '';
    document.getElementById('username').value = '';
    document.getElementById('itemNotes').value = '';
    document.getElementById('itemFavorite').checked = false;

    const container = document.getElementById('secretLevelsContainer');
    container.innerHTML = '';
    addSecretLevelField('1차 비밀번호', '');
    addSecretLevelField('2차 OTP / 핀번호', '');

    document.getElementById('itemModal').classList.add('active');
    document.getElementById('siteName').focus();
}

function openEditItemModal(id) {
    const item = appState.vaultItems.find((it) => it.id === id);
    if (!item) return;

    document.getElementById('modalTitle').textContent = '계정 정보 수정';
    document.getElementById('itemId').value = item.id;
    document.getElementById('siteName').value = item.siteName || '';
    document.getElementById('itemCategory').value = item.category || '기타';
    document.getElementById('siteUrl').value = item.siteUrl || '';
    document.getElementById('username').value = item.username || '';
    document.getElementById('itemNotes').value = item.notes || '';
    document.getElementById('itemFavorite').checked = Boolean(item.favorite);

    const container = document.getElementById('secretLevelsContainer');
    container.innerHTML = '';

    if (item.levels && item.levels.length > 0) {
        item.levels.forEach((lvl) => addSecretLevelField(lvl.name, lvl.value));
    } else {
        addSecretLevelField('1차 비밀번호', '');
    }

    document.getElementById('itemModal').classList.add('active');
}

function closeModal(modalId) {
    const el = document.getElementById(modalId);
    if (el) el.classList.remove('active');
}

function addSecretLevelField(name = '', value = '') {
    const container = document.getElementById('secretLevelsContainer');
    const div = document.createElement('div');
    div.className = 'level-input-item';

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'level-name-input';
    nameInput.placeholder = '단계명 (예: 1차, 결제핀)';
    nameInput.value = name;

    const valInput = document.createElement('input');
    valInput.type = 'text';
    valInput.className = 'level-val-input';
    valInput.placeholder = '비밀번호 / 핀번호';
    valInput.value = value;

    const genBtn = document.createElement('button');
    genBtn.type = 'button';
    genBtn.className = 'btn-gen-pw';
    genBtn.title = '강력한 무작위 비밀번호 생성';
    genBtn.textContent = '🎲';
    genBtn.addEventListener('click', () => {
        valInput.value = generateStrongPassword(16);
        showToast('강력한 무작위 비밀번호가 생성되었습니다.');
    });

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn-remove-level';
    removeBtn.title = '단계 삭제';
    removeBtn.textContent = '✕';
    removeBtn.addEventListener('click', () => div.remove());

    div.append(nameInput, valInput, genBtn, removeBtn);
    container.appendChild(div);
}

async function saveVaultItem(e) {
    e.preventDefault();
    const id = document.getElementById('itemId').value;
    const siteName = document.getElementById('siteName').value.trim();
    const category = document.getElementById('itemCategory').value;
    const siteUrl = document.getElementById('siteUrl').value.trim();
    const username = document.getElementById('username').value.trim();
    const notes = document.getElementById('itemNotes').value.trim();
    const favorite = document.getElementById('itemFavorite').checked;

    if (!siteName) return;

    const levels = [];
    document.querySelectorAll('#secretLevelsContainer .level-input-item').forEach((el) => {
        const lvlName = el.querySelector('.level-name-input').value.trim();
        const lvlVal = el.querySelector('.level-val-input').value.trim();
        if (lvlVal) {
            levels.push({ name: lvlName || '비밀번호', value: lvlVal });
        }
    });

    if (id) {
        const idx = appState.vaultItems.findIndex((it) => it.id === id);
        if (idx !== -1) {
            appState.vaultItems[idx] = {
                ...appState.vaultItems[idx],
                siteName,
                category,
                siteUrl,
                username,
                notes,
                favorite,
                levels,
                updatedAt: new Date().toISOString()
            };
        }
    } else {
        appState.vaultItems.unshift({
            id: `item_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
            siteName,
            category,
            siteUrl,
            username,
            notes,
            favorite,
            levels,
            createdAt: new Date().toISOString()
        });
    }

    await saveToLocalStorage();
    closeModal('itemModal');
    renderVaultList();
    showToast(id ? '계정 정보가 수정되었습니다.' : '새 계정이 암호화 저장되었습니다.', 'success');
}

async function deleteVaultItem(id) {
    const item = appState.vaultItems.find((it) => it.id === id);
    if (!item) return;
    if (!confirm(`'${item.siteName}' 계정을 정말 삭제하시겠습니까?`)) return;

    appState.vaultItems = appState.vaultItems.filter((it) => it.id !== id);
    appState.revealedItemIds.delete(id);
    await saveToLocalStorage();
    renderVaultList();
    showToast('계정이 삭제되었습니다.');
}

// --- 설정 모달 (숫자 오프셋 변경 / 마스터 비밀번호 변경 / 보안 설정) ---

function openSettingsModal(initialTab = 'offsetTab') {
    // 오프셋 UI 동기화
    const slider = document.getElementById('settingsOffsetSlider');
    slider.value = String(appState.secretOffset);
    updateSettingsOffsetPreview(appState.secretOffset);

    // 마스터 비밀번호 변경 폼 초기화
    document.getElementById('currentMasterPw').value = '';
    document.getElementById('newMasterPw').value = '';
    document.getElementById('newMasterPwConfirm').value = '';
    hideError('changePwError');
    updateStrengthMeter('', 'changeStrengthFill', 'changeStrengthText');

    // 보안 설정 동기화
    document.getElementById('autoLockSelect').value = String(appState.settings.autoLockMinutes);
    document.getElementById('clipboardClearToggle').checked = Boolean(appState.settings.clipboardAutoClear);

    switchSettingsTab(initialTab);
    document.getElementById('settingsModal').classList.add('active');
}

function switchSettingsTab(tabId) {
    document.querySelectorAll('.settings-tab').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.tab === tabId);
    });
    document.querySelectorAll('.settings-panel').forEach((panel) => {
        panel.classList.toggle('active', panel.id === tabId);
    });
}

function updateSettingsOffsetPreview(val) {
    const offset = parseInt(val, 10);
    const badge = document.getElementById('settingsOffsetBadge');
    const preview = document.getElementById('settingsOffsetPreview');

    if (offset === 0) {
        badge.textContent = '꺼짐 (0)';
        badge.classList.add('off');
        preview.textContent = '1234-5678 (원본)';
    } else {
        badge.textContent = `+${offset}`;
        badge.classList.remove('off');
        preview.textContent = shiftNumbers('1234-5678', offset);
    }
}

async function handleSaveOffset() {
    const newOffset = parseInt(document.getElementById('settingsOffsetSlider').value, 10);
    appState.secretOffset = newOffset;
    appState.isShiftRevealed = false;
    appState.revealedItemIds.clear();

    await saveToLocalStorage();
    updateShiftToolbarUI();
    renderVaultList();
    closeModal('settingsModal');

    if (newOffset === 0) {
        showToast('숫자 시프트가 해제되어 원본 숫자로 표시됩니다.', 'success');
    } else {
        showToast(`비밀 숫자 시프트가 +${newOffset}로 변경되었습니다!`, 'success');
    }
}

async function handleChangeMasterPassword(e) {
    e.preventDefault();
    hideError('changePwError');

    const currentPw = document.getElementById('currentMasterPw').value;
    const newPw = document.getElementById('newMasterPw').value;
    const confirmPw = document.getElementById('newMasterPwConfirm').value;
    const submitBtn = document.getElementById('btnChangeMasterPw');

    if (!currentPw || !newPw || !confirmPw) {
        showError('changePwError', '모든 비밀번호 입력란을 채워주세요.');
        return;
    }
    if (newPw.length < 4) {
        showError('changePwError', '새 마스터 비밀번호는 최소 4자 이상이어야 합니다.');
        return;
    }
    if (newPw !== confirmPw) {
        showError('changePwError', '새 마스터 비밀번호 확인이 일치하지 않습니다.');
        return;
    }
    if (currentPw === newPw) {
        showError('changePwError', '현재 비밀번호와 다른 새 비밀번호를 입력해주세요.');
        return;
    }

    const prevText = submitBtn.textContent;
    submitBtn.disabled = true;
    submitBtn.textContent = '검증 및 재암호화 중...';

    try {
        // 1) 현재 마스터 비밀번호 실제 복호화 검증
        const oldSaltArr = JSON.parse(localStorage.getItem(SALT_KEY));
        const oldSalt = new Uint8Array(oldSaltArr);
        const oldIterations = getStoredIterations();
        const verifyKey = await deriveKey(currentPw, oldSalt, oldIterations);
        const encryptedPackage = JSON.parse(localStorage.getItem(STORAGE_KEY));

        try {
            await decryptData(encryptedPackage, verifyKey);
        } catch (_) {
            showError('changePwError', '현재 마스터 비밀번호가 올바르지 않습니다.');
            return;
        }

        // 2) 새 랜덤 솔트 생성 & 새 키 파생 후 전체 재암호화
        const newSalt = crypto.getRandomValues(new Uint8Array(16));
        const newKey = await deriveKey(newPw, newSalt, CURRENT_ITERATIONS);

        const payload = {
            version: 2,
            offset: appState.secretOffset,
            settings: appState.settings,
            items: appState.vaultItems,
            updatedAt: new Date().toISOString()
        };
        const reEncrypted = await encryptData(payload, newKey);

        // 3) 스토리지 및 메모리 키 업데이트
        localStorage.setItem(SALT_KEY, JSON.stringify(Array.from(newSalt)));
        localStorage.setItem(META_KEY, JSON.stringify({ version: 2, iterations: CURRENT_ITERATIONS }));
        localStorage.setItem(STORAGE_KEY, JSON.stringify(reEncrypted));

        appState.masterKey = newKey;
        appState.kdfIterations = CURRENT_ITERATIONS;

        document.getElementById('currentMasterPw').value = '';
        document.getElementById('newMasterPw').value = '';
        document.getElementById('newMasterPwConfirm').value = '';

        closeModal('settingsModal');
        showToast('마스터 비밀번호가 변경되고 금고가 재암호화되었습니다! 새 백업을 권장합니다.', 'success');
    } catch (err) {
        console.error(err);
        showError('changePwError', '비밀번호 변경 중 오류가 발생했습니다.');
    } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = prevText;
    }
}

async function handleSecurityPreferenceChange() {
    appState.settings.autoLockMinutes = parseInt(document.getElementById('autoLockSelect').value, 10);
    appState.settings.clipboardAutoClear = document.getElementById('clipboardClearToggle').checked;
    await saveToLocalStorage();
    resetAutoLockTimer();
    showToast('보안 환경 설정이 저장되었습니다.');
}

function handleResetVault() {
    if (!confirm('⚠️ 정말로 이 기기의 모든 금고 데이터를 삭제하고 초기화하시겠습니까?\n백업 파일이 없으면 복구할 수 없습니다.')) {
        return;
    }
    if (!confirm('마지막 확인: 저장된 모든 비밀번호가 영구 삭제됩니다. 계속하시겠습니까?')) {
        return;
    }

    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem(SALT_KEY);
    localStorage.removeItem(META_KEY);
    lockVault('금고가 완전히 초기화되었습니다.');
}

// --- 클립보드 복사 & 자동 비우기 ---

function copyToClipboard(text, msg = '복사되었습니다!', isSecret = false) {
    const onCopied = () => {
        if (isSecret && appState.settings.clipboardAutoClear) {
            showToast(`${msg} (30초 후 클립보드 자동 삭제)`);
            scheduleClipboardClear();
        } else {
            showToast(msg);
        }
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(onCopied).catch(() => fallbackCopy(text, onCopied));
    } else {
        fallbackCopy(text, onCopied);
    }
}

function fallbackCopy(text, callback) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    callback();
}

function scheduleClipboardClear() {
    if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
    clipboardClearTimer = setTimeout(() => {
        if (navigator.clipboard && navigator.clipboard.writeText && document.hasFocus()) {
            navigator.clipboard.writeText('').then(() => {
                showToast('보안을 위해 클립보드가 자동 삭제되었습니다.');
            }).catch(() => {});
        }
    }, CLIPBOARD_CLEAR_MS);
}

function showToast(msg, type = 'info') {
    const toast = document.getElementById('vaultToast');
    if (!toast) return;
    toast.textContent = msg;
    toast.className = `toast show${type === 'success' ? ' toast-success' : type === 'warn' ? ' toast-warn' : ''}`;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
        toast.classList.remove('show');
    }, 2800);
}

// --- 백업 (내보내기 / 복원) ---

function exportBackup() {
    const encData = localStorage.getItem(STORAGE_KEY);
    const saltData = localStorage.getItem(SALT_KEY);

    if (!encData || !saltData) {
        showToast('백업할 데이터가 없습니다.', 'warn');
        return;
    }

    const backupObj = {
        app: 'SecretVault',
        version: '2.0',
        iterations: getStoredIterations(),
        salt: JSON.parse(saltData),
        encryptedPackage: JSON.parse(encData),
        exportedAt: new Date().toISOString()
    };

    const blob = new Blob([JSON.stringify(backupObj, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const today = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    a.href = url;
    a.download = `secret_vault_backup_${today}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('암호화된 백업 파일이 다운로드되었습니다!', 'success');
}

function triggerRestore() {
    const input = document.getElementById('restoreFileInput');
    input.value = '';
    input.click();
}

function handleFileRestore(e) {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
        try {
            const data = JSON.parse(event.target.result);
            if (!Array.isArray(data.salt) || !data.encryptedPackage?.iv || !data.encryptedPackage?.ciphertext) {
                alert('올바른 시크릿 볼트 백업 파일이 아닙니다.');
                return;
            }
            if (confirm('백업 파일을 가져오면 현재 기기의 금고 데이터가 교체됩니다. 계속하시겠습니까?')) {
                const iterations = typeof data.iterations === 'number' ? data.iterations : LEGACY_ITERATIONS;
                localStorage.setItem(SALT_KEY, JSON.stringify(data.salt));
                localStorage.setItem(META_KEY, JSON.stringify({ version: data.version === '2.0' ? 2 : 1, iterations }));
                localStorage.setItem(STORAGE_KEY, JSON.stringify(data.encryptedPackage));
                lockVault('백업 복원 완료! 백업 당시의 마스터 비밀번호로 로그인하세요.');
            }
        } catch (err) {
            alert('백업 파일을 읽는 도중 오류가 발생했습니다.');
        }
    };
    reader.readAsText(file);
}

// --- 샘플 데이터 ---

function getSampleVaultItems() {
    return [
        {
            id: 'sample_1',
            siteName: '네이버 (샘플)',
            category: '포털',
            siteUrl: 'https://nid.naver.com',
            username: 'my_naver_id',
            notes: '주 계정 / 필요 없으면 삭제하세요',
            favorite: true,
            levels: [
                { name: '1차 로그인 비밀번호', value: 'naverPass1234' },
                { name: '2차 OTP 복구코드', value: '987654' }
            ]
        },
        {
            id: 'sample_2',
            siteName: '신한은행 (샘플)',
            category: '금융',
            siteUrl: 'https://www.shinhan.com',
            username: 'bankuser01',
            notes: '이체 한도 및 보안 질문 예시',
            favorite: false,
            levels: [
                { name: '1차 웹 로그인 비번', value: 'bankPw2024!' },
                { name: '2차 간편이체 PIN (6자리)', value: '135790' },
                { name: '보안 질문 답변', value: '첫번째 애완동물: 해피' }
            ]
        }
    ];
}
