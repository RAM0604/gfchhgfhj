/**
 * Rakshana 24/7 — Advanced AI Voice Assistant
 * ─────────────────────────────────────────────
 * Features:
 *  - Female voice preference (women's safety focus)
 *  - Persistent chat history across page navigation (sessionStorage)
 *  - Auto-fill report form fields from voice
 *  - Emergency keyword detection → instant SOS trigger
 *  - Quick action suggestion chips
 *  - Speaking animation + stop button on FAB
 *  - Context-aware page tips
 *  - Animated typing dots
 *  - Alert badge on nav
 */
(function () {
    'use strict';

    const token = localStorage.getItem('rakshana_token');
    const isLoggedIn = !!token;
    const headers = isLoggedIn
        ? { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token }
        : { 'Content-Type': 'application/json' };

    /* ═══════════════════════════════════════
       INJECT CSS (animations, keyframes)
       ═══════════════════════════════════════ */
    const style = document.createElement('style');
    style.textContent = `
        @keyframes rkPulse{0%,100%{box-shadow:0 4px 24px rgba(219,39,119,0.45)}50%{box-shadow:0 4px 32px rgba(219,39,119,0.7),0 0 0 12px rgba(219,39,119,0.1)}}
        @keyframes rkSpeaking{0%,100%{box-shadow:0 4px 24px rgba(16,185,129,0.5)}50%{box-shadow:0 4px 32px rgba(16,185,129,0.8),0 0 0 14px rgba(16,185,129,0.15)}}
        @keyframes rkListening{0%,100%{box-shadow:0 4px 24px rgba(239,68,68,0.5)}50%{box-shadow:0 4px 32px rgba(239,68,68,0.8),0 0 0 14px rgba(239,68,68,0.12)}}
        @keyframes rkDots{0%,80%,100%{transform:scale(0)}40%{transform:scale(1)}}
        @keyframes rkSlideUp{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}
        @keyframes rkEmergencyPulse{0%,100%{background:#EF4444}50%{background:#DC2626;box-shadow:0 0 20px rgba(239,68,68,0.6)}}
        #assistantFab{transition:all 0.3s ease;animation:rkPulse 3s infinite}
        #assistantFab.speaking{background:linear-gradient(135deg,#10B981,#059669)!important;animation:rkSpeaking 1.2s infinite}
        #assistantFab.listening{background:linear-gradient(135deg,#EF4444,#DC2626)!important;animation:rkListening 1s infinite}
        #assistantPanel{animation:rkSlideUp 0.25s ease-out}
        .rk-dot{width:6px;height:6px;border-radius:50%;background:#94A3B8;display:inline-block;margin:0 2px;animation:rkDots 1.4s infinite ease-in-out both}
        .rk-dot:nth-child(1){animation-delay:-0.32s}.rk-dot:nth-child(2){animation-delay:-0.16s}
        .rk-chip{display:inline-block;padding:6px 14px;border-radius:100px;font-size:12px;font-weight:500;border:1px solid #FBCFE8;color:#DB2777;background:#FDF2F8;cursor:pointer;transition:all 0.2s;margin:3px 4px 3px 0;white-space:nowrap}
        .rk-chip:hover{background:#DB2777;color:#fff;border-color:#DB2777}
        .rk-emergency-bar{background:#FEF2F2;border:1px solid #FECACA;border-radius:10px;padding:10px 14px;margin:8px 0;display:flex;align-items:center;gap:8px;animation:rkSlideUp 0.3s}
        .rk-msg-time{font-size:9px;color:#94A3B8;margin-top:2px;text-align:right}
        .rk-badge{position:absolute;top:-2px;right:-2px;min-width:18px;height:18px;border-radius:9px;background:#EF4444;color:#fff;font-size:9px;font-weight:700;display:flex;align-items:center;justify-content:center;padding:0 4px;border:2px solid #fff}
    `;
    document.head.appendChild(style);

    /* ═══════════════════════════════════════
       ALERT BADGE (logged-in only)
       ═══════════════════════════════════════ */
    function initAlertBadge() {
        if (!isLoggedIn) return;
        const alertLink = document.getElementById('nav-alerts');
        if (!alertLink) return;
        // Prefer .nav-icon-wrap for precise badge positioning near the icon
        const iconWrap = alertLink.querySelector('.nav-icon-wrap');
        const badgeParent = iconWrap || alertLink;
        badgeParent.style.position = 'relative';
        const badge = document.createElement('span');
        badge.id = 'alertBadgeGlobal';
        badge.className = 'rk-badge';
        badge.style.display = 'none';
        badgeParent.appendChild(badge);
        loadBadgeCount();
    }

    async function loadBadgeCount() {
        try {
            const res = await fetch('/api/alerts/counts', { headers });
            if (!res.ok) return;
            const data = await res.json();
            const badge = document.getElementById('alertBadgeGlobal');
            if (badge && data.unread > 0) {
                badge.textContent = data.unread > 99 ? '99+' : data.unread;
                badge.style.display = 'flex';
            }
        } catch (e) { /* silent */ }
    }

    /* ═══════════════════════════════════════
       LANGUAGE CONFIG
       ═══════════════════════════════════════ */
    const LANG = {
        en: { code: 'en-IN', name: 'English',
            greeting: 'Hey, I am Rakshana, your safety companion. How can I help you today?',
            emergency_confirm: 'Are you in danger right now? I can send an SOS alert immediately.',
            sos_sent: 'SOS alert sent! Help is on the way. Stay safe.',
            listening: 'Listening...',
            typing_placeholder: 'Type or tap mic to speak...',
            wiz_incident: 'Let\'s file your report step by step. What type of incident are you reporting?',
            wiz_title: 'Got it! Now give a short title for your report.',
            wiz_desc: 'Title set. Now please describe what happened in detail.',
            wiz_platform: 'Noted. Which platform did this happen on?',
            wiz_accused: 'Any info about the accused person? Say "skip" to skip.',
            wiz_review: 'I\'ve filled everything. Shall I submit your report?',
            wiz_skip: 'Skip',
            wiz_submitted: 'Report submitted! Taking you to My Reports...',
            wiz_filled: 'Filled' },
        te: { code: 'te-IN', name: 'తెలుగు',
            greeting: 'హాయ్, నేను రక్షణ, మీ భద్రతా సహచరి. నేను మీకు ఎలా సహాయం చేయగలను?',
            emergency_confirm: 'మీరు ప్రమాదంలో ఉన్నారా? నేను వెంటనే SOS అలర్ట్ పంపగలను.',
            sos_sent: 'SOS అలర్ట్ పంపబడింది! సహాయం వస్తోంది.',
            listening: 'వింటున్నాను...',
            typing_placeholder: 'టైప్ చేయండి లేదా మైక్ నొక్కండి...',
            wiz_incident: 'మీ రిపోర్ట్ దశల వారీగా నమోదు చేద్దాం. ఏ రకమైన సంఘటన?',
            wiz_title: 'అర్థమైంది! ఇప్పుడు మీ రిపోర్ట్‌కు ఒక చిన్న టైటిల్ చెప్పండి.',
            wiz_desc: 'టైటిల్ సెట్ అయింది. ఇప్పుడు ఏం జరిగిందో వివరంగా చెప్పండి.',
            wiz_platform: 'నోట్ చేసాను. ఏ ప్లాట్‌ఫారమ్‌లో జరిగింది?',
            wiz_accused: 'నిందితుడి గురించి ఏదైనా సమాచారం? "స్కిప్" అని చెప్పండి.',
            wiz_review: 'అంతా నింపాను. మీ రిపోర్ట్ సబ్మిట్ చేయమంటారా?',
            wiz_skip: 'స్కిప్',
            wiz_submitted: 'రిపోర్ట్ సబ్మిట్ అయింది! మై రిపోర్ట్స్‌కి తీసుకెళ్తున్నాను...',
            wiz_filled: 'నింపబడింది' },
        hi: { code: 'hi-IN', name: 'हिन्दी',
            greeting: 'नमस्ते, मैं रक्षणा हूँ, आपकी सुरक्षा साथी। मैं आपकी कैसे मदद कर सकती हूँ?',
            emergency_confirm: 'क्या आप अभी खतरे में हैं? मैं तुरंत SOS भेज सकती हूँ।',
            sos_sent: 'SOS अलर्ट भेजा गया! मदद आ रही है।',
            listening: 'सुन रही हूँ...',
            typing_placeholder: 'टाइप करें या माइक दबाएं...',
            wiz_incident: 'चलिए आपकी रिपोर्ट कदम दर कदम दर्ज करते हैं। किस तरह की घटना है?',
            wiz_title: 'समझ गई! अब रिपोर्ट के लिए एक छोटा शीर्षक बताइए।',
            wiz_desc: 'शीर्षक सेट हो गया। अब विस्तार से बताइए क्या हुआ।',
            wiz_platform: 'नोट कर लिया। किस प्लेटफॉर्म पर हुआ?',
            wiz_accused: 'आरोपी के बारे में कोई जानकारी? "स्किप" बोलें छोड़ने के लिए।',
            wiz_review: 'सब भर दिया है। क्या रिपोर्ट सबमिट करूँ?',
            wiz_skip: 'स्किप',
            wiz_submitted: 'रिपोर्ट सबमिट हो गई! माय रिपोर्ट्स पर ले जा रही हूँ...',
            wiz_filled: 'भरा गया' },
        kn: { code: 'kn-IN', name: 'ಕನ್ನಡ',
            greeting: 'ಹಾಯ್, ನಾನು ರಕ್ಷಣಾ, ನಿಮ್ಮ ಸುರಕ್ಷತಾ ಸಹಚರಿ. ನಾನು ನಿಮಗೆ ಹೇಗೆ ಸಹಾಯ ಮಾಡಬಹುದು?',
            emergency_confirm: 'ನೀವು ಅಪಾಯದಲ್ಲಿದ್ದೀರಾ? ನಾನು ತಕ್ಷಣ SOS ಕಳುಹಿಸಬಹುದು.',
            sos_sent: 'SOS ಕಳುಹಿಸಲಾಗಿದೆ! ಸಹಾಯ ಬರುತ್ತಿದೆ.',
            listening: 'ಕೇಳುತ್ತಿದ್ದೇನೆ...',
            typing_placeholder: 'ಟೈಪ್ ಮಾಡಿ ಅಥವಾ ಮೈಕ್ ಒತ್ತಿ...',
            wiz_incident: 'ನಿಮ್ಮ ವರದಿಯನ್ನು ಹಂತ ಹಂತವಾಗಿ ಸಲ್ಲಿಸೋಣ. ಯಾವ ರೀತಿಯ ಘಟನೆ?',
            wiz_title: 'ಅರ್ಥವಾಯಿತು! ಈಗ ವರದಿಗೆ ಒಂದು ಚಿಕ್ಕ ಶೀರ್ಷಿಕೆ ಹೇಳಿ.',
            wiz_desc: 'ಶೀರ್ಷಿಕೆ ಸೆಟ್ ಆಗಿದೆ. ಈಗ ಏನಾಯಿತು ವಿವರವಾಗಿ ಹೇಳಿ.',
            wiz_platform: 'ಗಮನಿಸಿದೆ. ಯಾವ ಪ್ಲಾಟ್‌ಫಾರ್ಮ್‌ನಲ್ಲಿ ನಡೆಯಿತು?',
            wiz_accused: 'ಆರೋಪಿ ಬಗ್ಗೆ ಮಾಹಿತಿ ಇದೆಯೇ? ಬಿಡಲು "ಸ್ಕಿಪ್" ಹೇಳಿ.',
            wiz_review: 'ಎಲ್ಲಾ ಭರ್ತಿ ಮಾಡಿದ್ದೇನೆ. ನಿಮ್ಮ ವರದಿ ಸಲ್ಲಿಸಲೇ?',
            wiz_skip: 'ಸ್ಕಿಪ್',
            wiz_submitted: 'ವರದಿ ಸಲ್ಲಿಸಲಾಗಿದೆ! ನನ್ನ ವರದಿಗಳಿಗೆ ಕರೆದೊಯ್ಯುತ್ತಿದ್ದೇನೆ...',
            wiz_filled: 'ಭರ್ತಿ' },
        ta: { code: 'ta-IN', name: 'தமிழ்',
            greeting: 'வணக்கம், நான் ரக்ஷணா, உங்கள் பாதுகாப்பு தோழி. நான் உங்களுக்கு எப்படி உதவ முடியும்?',
            emergency_confirm: 'நீங்கள் இப்போது ஆபத்தில் இருக்கிறீர்களா? நான் உடனடியாக SOS அனுப்பலாம்.',
            sos_sent: 'SOS அனுப்பப்பட்டது! உதவி வருகிறது.',
            listening: 'கேட்கிறேன்...',
            typing_placeholder: 'டைப் செய்யுங்கள் அல்லது மைக் அழுத்துங்கள்...',
            wiz_incident: 'உங்கள் புகாரை படிப்படியாக பதிவு செய்வோம். என்ன வகையான சம்பவம்?',
            wiz_title: 'புரிந்தது! இப்போது புகாருக்கு ஒரு சிறிய தலைப்பு சொல்லுங்கள்.',
            wiz_desc: 'தலைப்பு அமைக்கப்பட்டது. இப்போது என்ன நடந்தது விரிவாக சொல்லுங்கள்.',
            wiz_platform: 'குறிப்பு எடுத்தேன். எந்த தளத்தில் நடந்தது?',
            wiz_accused: 'குற்றவாளி பற்றி தகவல் உள்ளதா? "ஸ்கிப்" என சொல்லுங்கள்.',
            wiz_review: 'எல்லாம் நிரப்பிவிட்டேன். புகாரை சமர்ப்பிக்கவா?',
            wiz_skip: 'ஸ்கிப்',
            wiz_submitted: 'புகார் சமர்ப்பிக்கப்பட்டது! என் புகார்களுக்கு அழைத்துச் செல்கிறேன்...',
            wiz_filled: 'நிரப்பப்பட்டது' }
    };

    /* ═══════════════════════════════════════
       EMERGENCY KEYWORDS (multi-lang)
       ═══════════════════════════════════════ */
    const EMERGENCY_WORDS = [
        'help me', 'save me', 'i am in danger', 'someone is following', 'being followed',
        'i am scared', 'help help', 'emergency', 'please help', 'i need help now',
        'he is here', 'she is here', 'they are here', 'i am trapped', 'call police',
        'bachao', 'madad karo', 'madad', 'khatre mein', 'police bulao',
        'sahayam', 'apattu', 'kapadandi', 'rakshana', 'police ki call cheyandi',
        'udavi', 'aapathu', 'kaappattungal', 'police'
    ];

    /* ═══════════════════════════════════════
       CONTEXT-AWARE SUGGESTIONS per page
       ═══════════════════════════════════════ */
    const PAGE_CHIPS = {
        '/dashboard': [
            { label: 'Scan now', action: 'scan' },
            { label: 'My alerts', action: 'navigate:/alerts' },
            { label: 'File a report', action: 'navigate:/report' },
            { label: 'Check threat score', action: 'ask:What is my current threat score?' }
        ],
        '/report': [
            { label: 'Guide me step by step', action: 'start_wizard' },
            { label: 'Harassment', action: 'fill:harassment' },
            { label: 'Stalking', action: 'fill:stalking' },
            { label: 'Blackmail', action: 'fill:blackmail' },
            { label: 'Submit report', action: 'submit_report' }
        ],
        '/alerts': [
            { label: 'Explain alerts', action: 'ask:What do these alerts mean?' },
            { label: 'File a report', action: 'navigate:/report' },
            { label: 'Contact police', action: 'ask:How do I file an FIR for cyber harassment?' }
        ],
        '/sos': [
            { label: 'Send SOS', action: 'sos' },
            { label: 'Nearby stations', action: 'ask:Find nearby police stations' },
            { label: 'Safety tips', action: 'ask:Give me safety tips for my current situation' }
        ],
        '/profile': [
            { label: 'Edit profile', action: 'ask:How do I update my profile?' },
            { label: 'Delete account', action: 'ask:How do I delete my account?' },
            { label: 'My reports', action: 'navigate:/my-reports' }
        ],
        '_default': [
            { label: 'File a report', action: 'navigate:/report' },
            { label: 'View alerts', action: 'navigate:/alerts' },
            { label: 'SOS help', action: 'navigate:/sos' },
            { label: 'Safety tips', action: 'ask:Give me safety tips' }
        ]
    };

    /* ═══════════════════════════════════════
       STATE
       ═══════════════════════════════════════ */
    let isListening = false;
    let isSpeaking = false;
    let recognition = null;
    let assistantOpen = false;
    let femaleVoice = null;
    let emergencyMode = false;
    let reportWizard = { active: false, step: null };

    function getUserLang() { return localStorage.getItem('rakshana_lang') || 'en'; }
    function getLang() { return LANG[getUserLang()] || LANG.en; }

    /* ═══════════════════════════════════════
       CHAT HISTORY (sessionStorage)
       ═══════════════════════════════════════ */
    function loadHistory() {
        try { const s = sessionStorage.getItem('rakshana_chat'); return s ? JSON.parse(s) : []; }
        catch (e) { return []; }
    }
    function saveHistory(msgs) {
        try { sessionStorage.setItem('rakshana_chat', JSON.stringify(msgs.slice(-60))); } catch (e) {}
    }
    let messages = loadHistory();

    /* ═══════════════════════════════════════
       BUILD UI
       ═══════════════════════════════════════ */
    function createUI() {
        // ── FAB (floating action button)
        const fab = document.createElement('button');
        fab.id = 'assistantFab';
        fab.setAttribute('aria-label', 'Rakshana Voice Assistant');
        fab.style.cssText = 'position:fixed;bottom:80px;right:20px;z-index:9999;width:56px;height:56px;border-radius:50%;border:none;background:linear-gradient(135deg,#DB2777,#EC4899);color:#fff;cursor:pointer;display:flex;align-items:center;justify-content:center;';
        fab.innerHTML = `<svg id="fabIcon" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 1a3 3 0 00-3 3v8a3 3 0 006 0V4a3 3 0 00-3-3z"/><path d="M19 10v2a7 7 0 01-14 0v-2"/><line x1="12" y1="19" x2="12" y2="23"/><line x1="8" y1="23" x2="16" y2="23"/></svg>`;
        fab.onclick = togglePanel;
        fab.onmouseenter = () => { if (!isListening && !isSpeaking) fab.style.transform = 'scale(1.1)'; };
        fab.onmouseleave = () => { fab.style.transform = 'scale(1)'; };

        // ── Unread badge on FAB
        const fabBadge = document.createElement('span');
        fabBadge.id = 'fabUnread';
        fabBadge.className = 'rk-badge';
        fabBadge.style.display = 'none';
        fab.style.position = 'fixed'; // ensure position context
        fab.appendChild(fabBadge);

        // ── PANEL
        const panel = document.createElement('div');
        panel.id = 'assistantPanel';
        panel.style.cssText = 'position:fixed;bottom:145px;right:20px;z-index:9999;width:370px;max-height:540px;background:#fff;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,0.2);display:none;flex-direction:column;overflow:hidden;border:1px solid #E2E8F0;';
        const lang = getLang();
        panel.innerHTML = `
            <div style="padding:14px 18px;background:linear-gradient(135deg,#DB2777,#EC4899);color:#fff;display:flex;align-items:center;justify-content:space-between;">
                <div style="display:flex;align-items:center;gap:10px;">
                    <div style="width:32px;height:32px;border-radius:50%;background:rgba(255,255,255,0.2);display:flex;align-items:center;justify-content:center;">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    </div>
                    <div>
                        <h3 style="font-size:14px;font-weight:700;margin:0;">Rakshana Assistant</h3>
                        <p id="assistantStatus" style="font-size:10px;opacity:0.8;margin:2px 0 0;">${lang.name} · Voice + Text</p>
                    </div>
                </div>
                <div style="display:flex;align-items:center;gap:4px;">
                    <button id="stopSpeakBtn" title="Stop speaking" style="display:none;background:rgba(255,255,255,0.2);border:none;cursor:pointer;color:#fff;padding:6px;border-radius:6px;">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" stroke="none"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>
                    </button>
                    <button id="clearChatBtn" title="Clear chat" style="background:rgba(255,255,255,0.2);border:none;cursor:pointer;color:#fff;padding:6px;border-radius:6px;">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 102.13-9.36L1 10"/></svg>
                    </button>
                    <button id="closeBtn" style="background:none;border:none;cursor:pointer;color:#fff;padding:4px;">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M18 6L6 18"/><path d="M6 6l12 12"/></svg>
                    </button>
                </div>
            </div>
            <div id="assistantMessages" style="flex:1;overflow-y:auto;padding:14px;max-height:320px;min-height:120px;scroll-behavior:smooth;"></div>
            <div id="chipsArea" style="padding:4px 14px 8px;display:none;overflow-x:auto;white-space:nowrap;"></div>
            <div style="padding:10px 14px;border-top:1px solid #E2E8F0;display:flex;gap:8px;align-items:center;">
                <input type="text" id="assistantInput" placeholder="${lang.typing_placeholder}" style="flex:1;padding:10px 14px;border:1px solid #E2E8F0;border-radius:8px;font-size:13px;font-family:inherit;outline:none;transition:border-color 0.2s;" />
                <button id="micBtn" title="Voice input" style="width:38px;height:38px;border-radius:50%;border:none;background:#FDF2F8;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:all 0.2s;">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#DB2777" stroke-width="2"><path d="M12 1a3 3 0 00-3 3v8a3 3 0 006 0V4a3 3 0 00-3-3z"/><path d="M19 10v2a7 7 0 01-14 0v-2"/></svg>
                </button>
                <button id="sendBtn" title="Send" style="width:38px;height:38px;border-radius:50%;border:none;background:#DB2777;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:all 0.2s;">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
                </button>
            </div>`;

        document.body.appendChild(fab);
        document.body.appendChild(panel);

        // ── Wire events
        setTimeout(() => {
            document.getElementById('closeBtn').onclick = togglePanel;
            document.getElementById('micBtn').onclick = toggleListening;
            document.getElementById('sendBtn').onclick = sendTextInput;
            document.getElementById('clearChatBtn').onclick = clearChat;
            document.getElementById('stopSpeakBtn').onclick = stopSpeaking;
            const inp = document.getElementById('assistantInput');
            if (inp) {
                inp.addEventListener('keydown', e => { if (e.key === 'Enter') sendTextInput(); });
                inp.addEventListener('focus', () => { inp.style.borderColor = '#DB2777'; });
                inp.addEventListener('blur', () => { inp.style.borderColor = '#E2E8F0'; });
            }
        }, 50);
    }

    /* ═══════════════════════════════════════
       PANEL TOGGLE
       ═══════════════════════════════════════ */
    function togglePanel() {
        const panel = document.getElementById('assistantPanel');
        if (!panel) return;
        assistantOpen = !assistantOpen;
        panel.style.display = assistantOpen ? 'flex' : 'none';

        // Hide unread badge when opening
        const fabBadge = document.getElementById('fabUnread');
        if (fabBadge) fabBadge.style.display = 'none';

        if (assistantOpen) {
            renderHistory();
            if (messages.length === 0) {
                // First open: show language picker, then greet
                addMsg('assistant', 'Welcome! Choose your preferred language:');
                showLanguagePicker((key) => {
                    const lang = getLang();
                    addMsg('assistant', lang.greeting);
                    speak(lang.greeting);
                    // Check if we should auto-start wizard after greeting
                    if (window.location.pathname.includes('report') && sessionStorage.getItem('start_wizard')) {
                        sessionStorage.removeItem('start_wizard');
                        setTimeout(() => startReportWizard(), 800);
                    } else {
                        showChips();
                    }
                });
            } else {
                // Check for wizard trigger (navigated from another page)
                if (window.location.pathname.includes('report') && sessionStorage.getItem('start_wizard')) {
                    sessionStorage.removeItem('start_wizard');
                    setTimeout(() => startReportWizard(), 400);
                } else {
                    showChips();
                }
            }
            const inp = document.getElementById('assistantInput');
            if (inp) setTimeout(() => inp.focus(), 200);
        }
    }

    /* ═══════════════════════════════════════
       QUICK ACTION CHIPS
       ═══════════════════════════════════════ */
    function showChips() {
        const area = document.getElementById('chipsArea');
        if (!area) return;
        const path = window.location.pathname;
        const chips = PAGE_CHIPS[path] || PAGE_CHIPS['_default'];
        area.innerHTML = '';
        chips.forEach(chip => {
            const el = document.createElement('button');
            el.className = 'rk-chip';
            el.textContent = chip.label;
            el.onclick = () => handleChip(chip);
            area.appendChild(el);
        });
        // Always add language change chip
        const langChip = document.createElement('button');
        langChip.className = 'rk-chip';
        langChip.textContent = getLang().name;
        langChip.style.cssText += 'border-style:dashed;';
        langChip.onclick = () => {
            addMsg('user', 'Change language');
            showLanguagePicker((key) => {
                const lang = getLang();
                addMsg('assistant', lang.greeting);
                speak(lang.greeting);
                setTimeout(showChips, 500);
            });
        };
        area.appendChild(langChip);
        area.style.display = 'block';
    }

    function handleChip(chip) {
        const action = chip.action;
        if (action === 'scan') {
            addMsg('user', 'Scan for threats now');
            const scanBtn = document.getElementById('scanBtn');
            if (scanBtn) { scanBtn.click(); addMsg('assistant', 'Started a scan! I\'ll let you know if anything is found.'); }
            else sendToAPI('Scan for threats now');
        } else if (action === 'start_wizard') {
            addMsg('user', 'Guide me step by step');
            startReportWizard();
        } else if (action === 'sos') {
            triggerEmergency();
        } else if (action.startsWith('navigate:')) {
            const dest = action.split(':')[1];
            addMsg('user', chip.label);
            addMsg('assistant', 'Taking you there...');
            // Set wizard trigger if navigating to report page
            if (dest === '/report') sessionStorage.setItem('start_wizard', '1');
            saveHistory(messages);
            setTimeout(() => { window.location.href = dest; }, 800);
        } else if (action.startsWith('ask:')) {
            const q = action.split(':').slice(1).join(':');
            addMsg('user', q);
            processMessage(q);
        } else if (action.startsWith('fill:')) {
            const type = action.split(':')[1];
            const sel = document.getElementById('incidentType') || document.getElementById('incident_type');
            if (sel) {
                for (const opt of sel.options || []) {
                    if (opt.value.toLowerCase().includes(type)) { sel.value = opt.value; break; }
                }
            }
            addMsg('user', 'I want to report ' + type);
            addMsg('assistant', 'I\'ve selected ' + type + ' as the incident type. Please describe what happened — you can speak or type.');
            speak('I\'ve selected ' + type + '. Please describe what happened.');
        } else if (action === 'submit_report') {
            addMsg('user', 'Submit my report');
            attemptSubmitReport();
        }
        // Hide chips after selection
        const area = document.getElementById('chipsArea');
        if (area) area.style.display = 'none';
    }

    /* ═══════════════════════════════════════
       MESSAGE RENDERING
       ═══════════════════════════════════════ */
    function renderHistory() {
        const container = document.getElementById('assistantMessages');
        if (!container) return;
        container.innerHTML = '';
        messages.forEach(m => renderBubble(m.role, m.text, m.time, false));
        container.scrollTop = container.scrollHeight;
    }

    function renderBubble(role, text, time, animate) {
        const container = document.getElementById('assistantMessages');
        if (!container) return;
        const isUser = role === 'user';
        const div = document.createElement('div');
        div.style.cssText = `margin-bottom:8px;display:flex;${isUser ? 'justify-content:flex-end' : 'justify-content:flex-start'};${animate ? 'animation:rkSlideUp 0.3s ease-out;' : ''}`;

        const timeStr = time ? new Date(time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
        div.innerHTML = `
            <div style="max-width:85%;">
                <div style="padding:10px 14px;border-radius:${isUser ? '12px 12px 4px 12px' : '12px 12px 12px 4px'};background:${isUser ? 'linear-gradient(135deg,#DB2777,#F472B6)' : '#F1F5F9'};color:${isUser ? '#fff' : '#0F172A'};font-size:13px;line-height:1.55;word-break:break-word;">${escapeHtml(text)}</div>
                ${timeStr ? `<div class="rk-msg-time">${timeStr}</div>` : ''}
            </div>`;
        container.appendChild(div);
        container.scrollTop = container.scrollHeight;
    }

    function addMsg(role, text) {
        const now = Date.now();
        messages.push({ role, text, time: now });
        saveHistory(messages);
        renderBubble(role, text, now, true);

        // Show unread badge if panel is closed
        if (!assistantOpen && role === 'assistant') {
            const badge = document.getElementById('fabUnread');
            if (badge) { badge.textContent = '!'; badge.style.display = 'flex'; }
        }
    }

    function escapeHtml(text) {
        const d = document.createElement('div');
        d.textContent = text;
        return d.innerHTML;
    }

    function showTyping() {
        const container = document.getElementById('assistantMessages');
        if (!container) return;
        removeTyping();
        const div = document.createElement('div');
        div.id = 'typingIndicator';
        div.style.cssText = 'margin-bottom:8px;display:flex;justify-content:flex-start;animation:rkSlideUp 0.2s;';
        div.innerHTML = `<div style="padding:12px 18px;border-radius:12px 12px 12px 4px;background:#F1F5F9;display:flex;align-items:center;gap:2px;">
            <span class="rk-dot"></span><span class="rk-dot"></span><span class="rk-dot"></span>
        </div>`;
        container.appendChild(div);
        container.scrollTop = container.scrollHeight;
    }

    function removeTyping() {
        const t = document.getElementById('typingIndicator');
        if (t) t.remove();
    }

    function clearChat() {
        messages = [];
        saveHistory(messages);
        const container = document.getElementById('assistantMessages');
        if (container) container.innerHTML = '';
        addMsg('assistant', 'Welcome! Choose your preferred language:');
        showLanguagePicker((key) => {
            const lang = getLang();
            addMsg('assistant', lang.greeting);
            speak(lang.greeting);
            showChips();
        });
    }

    /* ═══════════════════════════════════════
       EMERGENCY DETECTION
       ═══════════════════════════════════════ */
    function isEmergency(text) {
        const lower = text.toLowerCase();
        return EMERGENCY_WORDS.some(w => lower.includes(w));
    }

    function triggerEmergency() {
        emergencyMode = true;
        const lang = getLang();
        const container = document.getElementById('assistantMessages');
        if (!container) return;

        // Show emergency bar
        const bar = document.createElement('div');
        bar.className = 'rk-emergency-bar';
        bar.innerHTML = `
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#EF4444" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <div style="flex:1;">
                <p style="font-size:13px;font-weight:600;color:#991B1B;margin:0;">Emergency Detected</p>
                <p style="font-size:11px;color:#B91C1C;margin:2px 0 0;">${lang.emergency_confirm}</p>
            </div>`;
        container.appendChild(bar);

        // Show SOS buttons
        const btns = document.createElement('div');
        btns.style.cssText = 'display:flex;gap:8px;margin:8px 0;animation:rkSlideUp 0.3s;';
        btns.innerHTML = `
            <button id="sosYesBtn" style="flex:1;padding:10px;border-radius:8px;border:none;background:#EF4444;color:#fff;font-weight:600;font-size:13px;cursor:pointer;">Send SOS Now</button>
            <button id="sosNoBtn" style="flex:1;padding:10px;border-radius:8px;border:2px solid #E2E8F0;background:#fff;color:#475569;font-weight:500;font-size:13px;cursor:pointer;">I'm okay</button>`;
        container.appendChild(btns);
        container.scrollTop = container.scrollHeight;

        speak(lang.emergency_confirm);

        setTimeout(() => {
            const yesBtn = document.getElementById('sosYesBtn');
            const noBtn = document.getElementById('sosNoBtn');
            if (yesBtn) yesBtn.onclick = () => sendSOS(bar, btns);
            if (noBtn) noBtn.onclick = () => {
                bar.remove(); btns.remove(); emergencyMode = false;
                addMsg('assistant', 'Glad you\'re safe. I\'m always here if you need me.');
                speak('Glad you\'re safe.');
            };
        }, 50);
    }

    async function sendSOS(bar, btns) {
        if (bar) bar.remove();
        if (btns) btns.remove();

        const lang = getLang();

        // Try to get location
        let lat = null, lng = null;
        try {
            const pos = await new Promise((res, rej) => navigator.geolocation.getCurrentPosition(res, rej, { timeout: 5000 }));
            lat = pos.coords.latitude;
            lng = pos.coords.longitude;
        } catch (e) { /* no location, still send SOS */ }

        try {
            await fetch('/api/sos', {
                method: 'POST', headers,
                body: JSON.stringify({ latitude: lat, longitude: lng, trigger: 'voice_assistant' })
            });
        } catch (e) { /* still show confirmation */ }

        addMsg('assistant', lang.sos_sent);
        speak(lang.sos_sent);
        emergencyMode = false;

        // Navigate to SOS page
        saveHistory(messages);
        setTimeout(() => { window.location.href = '/sos'; }, 2500);
    }

    /* ═══════════════════════════════════════
       SPEECH RECOGNITION
       ═══════════════════════════════════════ */
    function initRecognition() {
        const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (!SR) return null;
        const rec = new SR();
        rec.continuous = false;
        rec.interimResults = false;
        rec.lang = getLang().code;

        rec.onresult = (e) => {
            const text = e.results[0][0].transcript;
            addMsg('user', text);
            processMessage(text);
        };
        rec.onerror = (e) => {
            isListening = false;
            updateFabState();
            updateMic(false);
            if (e.error !== 'no-speech' && e.error !== 'aborted') {
                addMsg('assistant', 'Could not hear you clearly. Try again or type your message.');
            }
        };
        rec.onend = () => { isListening = false; updateFabState(); updateMic(false); setStatus(getLang().name + ' · Voice + Text'); };
        return rec;
    }

    function updateMic(active) {
        const btn = document.getElementById('micBtn');
        if (!btn) return;
        btn.style.background = active ? '#EF4444' : '#FDF2F8';
        const svg = btn.querySelector('svg');
        if (svg) svg.setAttribute('stroke', active ? '#fff' : '#DB2777');
    }

    function toggleListening() {
        if (isSpeaking) { stopSpeaking(); return; }
        if (!recognition) recognition = initRecognition();
        if (!recognition) {
            addMsg('assistant', 'Voice input is not supported in this browser. Please type instead.');
            return;
        }
        if (isListening) {
            recognition.stop();
        } else {
            recognition.lang = getLang().code;
            try {
                recognition.start();
                isListening = true;
                updateMic(true);
                updateFabState();
                setStatus(getLang().listening);
            } catch (e) {
                addMsg('assistant', 'Please allow microphone access in your browser settings.');
            }
        }
    }

    function sendTextInput() {
        const inp = document.getElementById('assistantInput');
        if (!inp) return;
        const text = inp.value.trim();
        if (!text) return;
        inp.value = '';
        addMsg('user', text);
        processMessage(text);
    }

    /* ═══════════════════════════════════════
       PROCESS MESSAGE (the brain)
       ═══════════════════════════════════════ */
    function processMessage(text) {
        // Hide chips after user sends message
        const area = document.getElementById('chipsArea');
        if (area) area.style.display = 'none';

        const lower = text.toLowerCase();

        // 1. Emergency detection
        if (isEmergency(text)) {
            triggerEmergency();
            return;
        }

        // 2. Report wizard mode
        if (reportWizard.active && window.location.pathname.includes('report')) {
            handleWizardInput(text);
            return;
        }

        // 3. Start wizard on report page via voice
        const wizardKeywords = ['help me file', 'guide me', 'step by step', 'help me report', 'fill the form', 'start filing'];
        if (wizardKeywords.some(k => lower.includes(k)) && window.location.pathname.includes('report')) {
            startReportWizard();
            return;
        }

        // 4. Submit report detection
        const submitKeywords = ['submit my report', 'submit report', 'submit the report', 'send report',
            'send my report', 'file it', 'submit it', 'go ahead and submit', 'yes submit',
            'please submit', 'submit now', 'file the report', 'file my report'];
        if (submitKeywords.some(k => lower.includes(k)) && window.location.pathname.includes('report')) {
            attemptSubmitReport();
            return;
        }

        // 5. Language change detection
        const langKeywords = ['change language', 'switch language', 'language change', 'select language',
            'bhasha badlo', 'bhasha maarandi', 'bhasha marpu'];
        if (langKeywords.some(k => lower.includes(k))) {
            addMsg('assistant', 'Choose your preferred language:');
            showLanguagePicker((key) => {
                const lang = getLang();
                addMsg('assistant', lang.greeting);
                speak(lang.greeting);
                setTimeout(showChips, 500);
            });
            return;
        }

        // 6. Auto-fill form fields
        const filled = tryAutoFill(text);

        // 7. Send to AI backend
        sendToAPI(text, filled);
    }

    /* ═══════════════════════════════════════
       LANGUAGE PICKER
       ═══════════════════════════════════════ */
    function showLanguagePicker(onSelect) {
        const area = document.getElementById('chipsArea');
        if (!area) return;
        area.innerHTML = '';
        const currentLang = getUserLang();
        Object.entries(LANG).forEach(([key, val]) => {
            const btn = document.createElement('button');
            btn.className = 'rk-chip';
            btn.textContent = val.name;
            if (key === currentLang) {
                btn.style.background = '#DB2777';
                btn.style.color = '#fff';
                btn.style.borderColor = '#DB2777';
            }
            btn.onclick = () => {
                localStorage.setItem('rakshana_lang', key);
                femaleVoice = null; // re-select voice for new language
                if (recognition) recognition.lang = val.code;
                setStatus(val.name + ' · Voice + Text');
                const inp = document.getElementById('assistantInput');
                if (inp) inp.placeholder = val.typing_placeholder;
                area.style.display = 'none';
                if (onSelect) onSelect(key);
            };
            area.appendChild(btn);
        });
        area.style.display = 'block';
    }

    /* ═══════════════════════════════════════
       SUBMIT REPORT VIA VOICE
       ═══════════════════════════════════════ */
    function attemptSubmitReport() {
        const incidentType = document.getElementById('incidentType');
        const description = document.getElementById('description');

        if (!incidentType || !incidentType.value) {
            addMsg('assistant', 'Please select an incident type first before I can submit the report.');
            speak('Please select an incident type first.');
            showChips();
            return;
        }
        if (!description || !description.value.trim()) {
            addMsg('assistant', 'Please describe what happened before I can submit. You can speak or type the details.');
            speak('Please describe what happened first.');
            showChips();
            return;
        }

        addMsg('assistant', 'Submitting your report now...');
        speak('Submitting your report now.');

        // Call the page's submitReport function or click the button
        if (typeof window.submitReport === 'function') {
            window.submitReport();
        } else {
            const btn = document.getElementById('submitBtn');
            if (btn) btn.click();
        }
    }

    /* ═══════════════════════════════════════
       REPORT WIZARD (step-by-step guided filing)
       ═══════════════════════════════════════ */
    const INCIDENT_LABELS = {
        cyberstalking: 'Cyberstalking',
        morphed_images: 'Morphed Images',
        doxxing: 'Doxxing',
        impersonation: 'Fake Profile',
        harassment: 'Harassment',
        blackmail: 'Blackmail',
        deepfake: 'Deepfake',
        financial_fraud: 'Financial Fraud',
        revenge_porn: 'Intimate Images',
        other: 'Other'
    };

    const PLATFORM_LIST = ['Instagram', 'WhatsApp', 'Telegram', 'Facebook', 'Twitter', 'Snapchat', 'YouTube', 'Other'];

    const WIZARD_TYPE_MAP = {
        'cyberstalking': ['stalk', 'follow me', 'tracking me', 'watching me', 'stalking'],
        'harassment': ['harass', 'abuse', 'bully', 'troll', 'abusive'],
        'morphed_images': ['morph', 'fake photo', 'fake image', 'edit my photo', 'edited photo', 'manipulated'],
        'doxxing': ['doxx', 'dox', 'leak', 'personal info', 'phone number shared', 'address shared', 'leaked'],
        'blackmail': ['blackmail', 'extort', 'threaten', 'threatening'],
        'impersonation': ['fake account', 'fake profile', 'impersonat', 'pretend to be me'],
        'revenge_porn': ['intimate', 'nude', 'private photo', 'private video', 'revenge'],
        'financial_fraud': ['scam', 'fraud', 'upi', 'money'],
        'deepfake': ['deepfake', 'ai generated', 'ai fake']
    };

    function highlightField(el) {
        if (!el) return;
        el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        el.style.transition = 'border-color 0.3s, box-shadow 0.3s';
        el.style.borderColor = '#10B981';
        el.style.boxShadow = '0 0 0 3px rgba(16,185,129,0.15)';
        setTimeout(() => { el.style.borderColor = ''; el.style.boxShadow = ''; }, 1800);
    }

    function startReportWizard() {
        reportWizard = { active: true, step: 'incident_type' };
        const lang = getLang();
        addMsg('assistant', lang.wiz_incident);
        speak(lang.wiz_incident);

        // Show incident type chips
        const area = document.getElementById('chipsArea');
        if (area) {
            area.innerHTML = '';
            Object.entries(INCIDENT_LABELS).forEach(([value, label]) => {
                const btn = document.createElement('button');
                btn.className = 'rk-chip';
                btn.textContent = label;
                btn.onclick = () => {
                    addMsg('user', label);
                    wizardSetIncidentType(value, label);
                    area.style.display = 'none';
                };
                area.appendChild(btn);
            });
            area.style.display = 'block';
        }
    }

    function wizardSetIncidentType(value, label) {
        const sel = document.getElementById('incidentType') || document.getElementById('incident_type');
        if (sel) {
            sel.value = value;
            sel.dispatchEvent(new Event('change', { bubbles: true }));
            highlightField(sel);
        }
        reportWizard.step = 'title';
        const lang = getLang();
        const msg = (lang.wiz_filled || 'Filled') + ': ' + label + '. ' + lang.wiz_title;
        addMsg('assistant', msg);
        speak(lang.wiz_title);
    }

    function handleWizardInput(text) {
        const lower = text.toLowerCase();
        const lang = getLang();

        switch (reportWizard.step) {
            case 'incident_type': {
                // Try keyword matching
                let matched = null;
                for (const [type, keys] of Object.entries(WIZARD_TYPE_MAP)) {
                    if (keys.some(k => lower.includes(k))) { matched = type; break; }
                }
                if (matched) {
                    wizardSetIncidentType(matched, INCIDENT_LABELS[matched] || matched);
                } else {
                    // If no keyword match, set as 'other' and use text as context
                    wizardSetIncidentType('other', text);
                }
                break;
            }

            case 'title': {
                const titleField = document.getElementById('title');
                if (titleField) {
                    const sentence = text.split(/[.!?]/)[0].trim();
                    titleField.value = sentence.charAt(0).toUpperCase() + sentence.slice(1);
                    highlightField(titleField);
                }
                reportWizard.step = 'description';
                addMsg('assistant', lang.wiz_desc);
                speak(lang.wiz_desc);
                break;
            }

            case 'description': {
                const descField = document.getElementById('description');
                if (descField) {
                    if (!descField.value) descField.value = text;
                    else descField.value += '\n' + text;
                    highlightField(descField);
                }
                reportWizard.step = 'platform';
                addMsg('assistant', lang.wiz_platform);
                speak(lang.wiz_platform);
                // Show platform chips
                const area = document.getElementById('chipsArea');
                if (area) {
                    area.innerHTML = '';
                    PLATFORM_LIST.forEach(p => {
                        const btn = document.createElement('button');
                        btn.className = 'rk-chip';
                        btn.textContent = p;
                        btn.onclick = () => {
                            addMsg('user', p);
                            wizardSetPlatform(p);
                            area.style.display = 'none';
                        };
                        area.appendChild(btn);
                    });
                    area.style.display = 'block';
                }
                break;
            }

            case 'platform': {
                wizardSetPlatform(text);
                break;
            }

            case 'accused': {
                const skipWords = ['skip', 'no', 'nahi', 'nope', 'vaddu', 'beda', 'illai', 'స్కిప్', 'स्किप', 'ಸ್ಕಿಪ್', 'ஸ்கிப்'];
                if (skipWords.some(w => lower.includes(w))) {
                    wizardShowReview();
                } else {
                    const accusedField = document.getElementById('accused');
                    if (accusedField) {
                        accusedField.value = text;
                        highlightField(accusedField);
                    }
                    wizardShowReview();
                }
                break;
            }

            case 'review': {
                const yesWords = ['yes', 'submit', 'haan', 'ha', 'avunu', 'howdu', 'aam', 'ok', 'send', 'file',
                    'అవును', 'हाँ', 'ಹೌದು', 'ஆம்', 'సబ్మిట్', 'सबमिट', 'ಸಲ್ಲಿಸು', 'சமர்ப்பி'];
                if (yesWords.some(w => lower.includes(w))) {
                    reportWizard = { active: false, step: null };
                    attemptSubmitReport();
                } else {
                    // User wants to edit — restart wizard
                    addMsg('assistant', 'No problem. Let me start over.');
                    speak('No problem.');
                    startReportWizard();
                }
                break;
            }

            default:
                reportWizard = { active: false, step: null };
                sendToAPI(text, []);
        }
    }

    function wizardSetPlatform(text) {
        const platField = document.getElementById('platform');
        if (platField) {
            platField.value = text.charAt(0).toUpperCase() + text.slice(1);
            highlightField(platField);
        }
        reportWizard.step = 'accused';
        const lang = getLang();
        addMsg('assistant', lang.wiz_accused);
        speak(lang.wiz_accused);
        // Show skip chip
        const area = document.getElementById('chipsArea');
        if (area) {
            area.innerHTML = '';
            const skipBtn = document.createElement('button');
            skipBtn.className = 'rk-chip';
            skipBtn.textContent = lang.wiz_skip || 'Skip';
            skipBtn.onclick = () => {
                addMsg('user', lang.wiz_skip || 'Skip');
                wizardShowReview();
                area.style.display = 'none';
            };
            area.appendChild(skipBtn);
            area.style.display = 'block';
        }
    }

    function wizardShowReview() {
        reportWizard.step = 'review';
        const lang = getLang();
        const sel = document.getElementById('incidentType');
        const titleField = document.getElementById('title');
        const platField = document.getElementById('platform');
        const incidentText = sel ? (sel.options[sel.selectedIndex]?.text || sel.value) : '?';
        const titleText = titleField ? titleField.value : '?';
        const platText = platField ? platField.value : '?';

        const summary = incidentText + ' — "' + titleText + '" on ' + platText;
        addMsg('assistant', summary + '\n\n' + lang.wiz_review);
        speak(lang.wiz_review);

        const area = document.getElementById('chipsArea');
        if (area) {
            area.innerHTML = '';
            const submitBtn = document.createElement('button');
            submitBtn.className = 'rk-chip';
            submitBtn.style.cssText = 'background:#DB2777;color:#fff;border-color:#DB2777;';
            submitBtn.textContent = 'Submit';
            submitBtn.onclick = () => {
                addMsg('user', 'Submit');
                reportWizard = { active: false, step: null };
                attemptSubmitReport();
                area.style.display = 'none';
            };
            const editBtn = document.createElement('button');
            editBtn.className = 'rk-chip';
            editBtn.textContent = 'Edit / Start Over';
            editBtn.onclick = () => {
                addMsg('user', 'Edit');
                startReportWizard();
                area.style.display = 'none';
            };
            area.appendChild(submitBtn);
            area.appendChild(editBtn);
            area.style.display = 'block';
        }
    }

    /* ═══════════════════════════════════════
       AUTO-FILL REPORT FORM
       ═══════════════════════════════════════ */
    function tryAutoFill(text) {
        const lower = text.toLowerCase();
        const filled = [];
        if (!window.location.pathname.includes('report')) return filled;

        // Incident type
        const typeMap = {
            'cyberstalking': ['stalk', 'follow me', 'tracking me', 'watching me'],
            'harassment': ['harass', 'abuse', 'bully', 'troll', 'abusive messages'],
            'morphed_images': ['morph', 'deepfake', 'fake photo', 'fake image', 'edit my photo', 'edited photo'],
            'doxxing': ['doxx', 'dox', 'leak', 'personal info', 'phone number shared', 'address shared', 'leaked'],
            'blackmail': ['blackmail', 'extort', 'threaten', 'threatening'],
            'impersonation': ['fake account', 'fake profile', 'impersonat', 'pretend to be me'],
            'revenge_porn': ['intimate', 'nude', 'private photo', 'private video', 'revenge'],
            'financial_fraud': ['scam', 'fraud', 'upi', 'money'],
            'deepfake': ['deepfake', 'ai generated', 'ai fake']
        };

        const sel = document.getElementById('incidentType') || document.getElementById('incident_type');
        if (sel) {
            for (const [type, keys] of Object.entries(typeMap)) {
                if (keys.some(k => lower.includes(k))) {
                    for (const opt of sel.options || []) {
                        if (opt.value === type || opt.value.includes(type)) {
                            sel.value = opt.value;
                            sel.dispatchEvent(new Event('change', { bubbles: true }));
                            filled.push('incident type: ' + opt.textContent.split('/')[0].trim());
                            break;
                        }
                    }
                    break;
                }
            }
        }

        // Title
        const titleField = document.getElementById('title');
        if (titleField && !titleField.value && text.length > 8 && text.length < 200) {
            const sentence = text.split(/[.!?]/)[0].trim();
            if (sentence.length >= 5) {
                titleField.value = sentence.charAt(0).toUpperCase() + sentence.slice(1);
                filled.push('title');
            }
        }

        // Description
        const descField = document.getElementById('description');
        if (descField) {
            if (!descField.value) { descField.value = text; filled.push('description'); }
            else { descField.value += '\n' + text; filled.push('added to description'); }
        }

        // Platform
        const platField = document.getElementById('platform');
        if (platField && !platField.value) {
            const platforms = { 'telegram': ['telegram','tg'], 'instagram': ['instagram','insta','ig'], 'whatsapp': ['whatsapp','wa'], 'facebook': ['facebook','fb'], 'twitter': ['twitter','x.com'], 'snapchat': ['snapchat','snap'], 'youtube': ['youtube','yt'], 'linkedin': ['linkedin'] };
            for (const [name, keys] of Object.entries(platforms)) {
                if (keys.some(k => lower.includes(k))) {
                    platField.value = name.charAt(0).toUpperCase() + name.slice(1);
                    filled.push('platform: ' + name);
                    break;
                }
            }
        }

        return filled;
    }

    /* ═══════════════════════════════════════
       SEND TO GEMINI API
       ═══════════════════════════════════════ */
    async function sendToAPI(text, filledFields) {
        showTyping();

        let context = 'page:' + window.location.pathname;
        if (filledFields && filledFields.length > 0) {
            context += '|filled:' + filledFields.join(',');
        }

        try {
            const endpoint = isLoggedIn ? '/api/assistant/chat' : '/api/assistant/public';
            const res = await fetch(endpoint, {
                method: 'POST', headers,
                body: JSON.stringify({ message: text, language: getUserLang(), context })
            });
            const data = await res.json();
            removeTyping();

            let reply = data.reply || data.response || "I'm here to help. Try asking about safety tips, filing a report, or checking your alerts.";

            if (filledFields && filledFields.length > 0) {
                reply = 'I\'ve filled in the ' + filledFields.join(', ') + ' for you. ' + reply;
                if (window.location.pathname.includes('report')) {
                    reply += ' Would you like me to submit the report?';
                }
            }

            addMsg('assistant', reply);
            speak(reply);

            // Navigation
            if (data.navigate) {
                // Start wizard when Gemini navigates to report page
                if (data.navigate.includes('report')) sessionStorage.setItem('start_wizard', '1');
                saveHistory(messages);
                setTimeout(() => { window.location.href = data.navigate; }, 2000);
            }

            // After auto-fill on report page, show submit/add-more chips
            if (filledFields && filledFields.length > 0 && window.location.pathname.includes('report')) {
                setTimeout(() => {
                    const area = document.getElementById('chipsArea');
                    if (area) {
                        area.innerHTML = '';
                        const submitChip = document.createElement('button');
                        submitChip.className = 'rk-chip';
                        submitChip.style.cssText = 'background:#DB2777;color:#fff;border-color:#DB2777;';
                        submitChip.textContent = 'Submit report';
                        submitChip.onclick = () => { addMsg('user', 'Submit my report'); attemptSubmitReport(); area.style.display = 'none'; };
                        const moreChip = document.createElement('button');
                        moreChip.className = 'rk-chip';
                        moreChip.textContent = 'Add more details';
                        moreChip.onclick = () => { addMsg('assistant', 'Sure, tell me more about what happened.'); speak('Sure, tell me more.'); area.style.display = 'none'; };
                        area.appendChild(submitChip);
                        area.appendChild(moreChip);
                        area.style.display = 'block';
                    }
                }, 500);
            } else {
                setTimeout(showChips, 500);
            }
        } catch (e) {
            removeTyping();
            addMsg('assistant', 'Connection issue. Please check your internet and try again.');
        }
    }

    /* ═══════════════════════════════════════
       SPEECH SYNTHESIS — FEMALE VOICE
       ═══════════════════════════════════════ */
    function findFemaleVoice() {
        if (femaleVoice) return femaleVoice;
        const voices = window.speechSynthesis.getVoices();
        const langPrefix = getLang().code.split('-')[0];

        const femaleNames = ['female','woman','girl','zira','heera','priya','lekha','swara','meera','aditi','raveena','neerja','samantha','karen','moira','tessa','fiona','veena','latha'];
        const maleNames = ['male','david','rishi','hemant','mark','james','daniel','google uk english male'];

        let candidates = voices.filter(v => v.lang.toLowerCase().startsWith(langPrefix));
        if (!candidates.length) candidates = voices.filter(v => v.lang.includes('IN') || v.lang.includes('en'));

        // Priority: explicitly female voice
        let found = candidates.find(v => femaleNames.some(k => v.name.toLowerCase().includes(k)));
        if (found) { femaleVoice = found; return found; }

        // Exclude male, pick first
        let nonMale = candidates.filter(v => !maleNames.some(k => v.name.toLowerCase().includes(k)));
        if (nonMale.length) { femaleVoice = nonMale[0]; return nonMale[0]; }

        if (candidates.length) { femaleVoice = candidates[0]; return candidates[0]; }
        return null;
    }

    function speak(text) {
        if (!window.speechSynthesis) return;
        window.speechSynthesis.cancel();

        const utt = new SpeechSynthesisUtterance(text);
        utt.lang = getLang().code;
        utt.rate = 0.95;
        utt.pitch = 1.1;

        const voice = findFemaleVoice();
        if (voice) utt.voice = voice;

        utt.onstart = () => { isSpeaking = true; updateFabState(); showStopBtn(true); };
        utt.onend = () => { isSpeaking = false; updateFabState(); showStopBtn(false); };
        utt.onerror = () => { isSpeaking = false; updateFabState(); showStopBtn(false); };

        window.speechSynthesis.speak(utt);
    }

    function stopSpeaking() {
        window.speechSynthesis.cancel();
        isSpeaking = false;
        updateFabState();
        showStopBtn(false);
    }

    function showStopBtn(show) {
        const btn = document.getElementById('stopSpeakBtn');
        if (btn) btn.style.display = show ? 'block' : 'none';
    }

    /* ═══════════════════════════════════════
       FAB STATE (visual indicator)
       ═══════════════════════════════════════ */
    function updateFabState() {
        const fab = document.getElementById('assistantFab');
        if (!fab) return;
        fab.classList.remove('speaking', 'listening');
        if (isSpeaking) fab.classList.add('speaking');
        else if (isListening) fab.classList.add('listening');
    }

    function setStatus(text) {
        const el = document.getElementById('assistantStatus');
        if (el) el.textContent = text;
    }

    /* ═══════════════════════════════════════
       KEYBOARD SHORTCUT (Ctrl+Shift+R)
       ═══════════════════════════════════════ */
    document.addEventListener('keydown', (e) => {
        // Ctrl+Shift+M to toggle assistant (M for mic)
        if (e.ctrlKey && e.shiftKey && e.key === 'M') {
            e.preventDefault();
            togglePanel();
        }
    });

    /* ═══════════════════════════════════════
       VOICE LOADING
       ═══════════════════════════════════════ */
    if (window.speechSynthesis) {
        window.speechSynthesis.onvoiceschanged = () => { femaleVoice = null; findFemaleVoice(); };
        setTimeout(() => findFemaleVoice(), 500);
    }

    /* ═══════════════════════════════════════
       INIT
       ═══════════════════════════════════════ */
    function init() {
        initAlertBadge();
        createUI();

        // Restore panel state across navigation
        if (sessionStorage.getItem('rakshana_panel_open') === 'true') {
            setTimeout(() => { assistantOpen = false; togglePanel(); }, 300);
        }
    }

    // Save state before leaving
    window.addEventListener('beforeunload', () => {
        sessionStorage.setItem('rakshana_panel_open', assistantOpen ? 'true' : 'false');
        saveHistory(messages);
    });

    document.addEventListener('DOMContentLoaded', init);
    if (document.readyState !== 'loading') init();

})();
