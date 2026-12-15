document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('ms-password');
    if (!form) return;

    const hide = [];
    for (const button of form.querySelectorAll('.ms-toggle')) {
        const input = document.getElementById(button.getAttribute('aria-controls'));
        const setVisible = visible => {
            input.type = visible ? 'text' : 'password';
            button.textContent = visible ? 'Hide' : 'Show';
            button.setAttribute('aria-label', button.textContent + ' ' + button.dataset.field);
        };

        setVisible(false);
        button.hidden = false;
        button.addEventListener('click', () => setVisible(input.type === 'password'));
        hide.push(() => setVisible(false));
    }

    const password = form.querySelector('#ms-new');
    const confirmation = form.querySelector('#ms-confirm');
    const strength = form.querySelector('#ms-strength');
    const blocked = new Set(strength.dataset.blocked.split(' '));
    const user = form.querySelector('.ms-account').textContent;
    const [name, domain] = user.split('@');
    const context = [user, name, domain, domain?.split('.')[0], 'roundcube', 'webmail', 'mailseal'].filter(Boolean);
    let timer;
    function measure() {
        const value = password.value;
        strength.textContent = '';
        delete strength.dataset.score;
        if (!value) return;
        if (value.length > 256 || new TextEncoder().encode(value).length > 256) {
            strength.textContent = 'Use at most 256 bytes.';
        } else if (Array.from(value).length < 16) {
            strength.textContent = 'Too short';
        } else if (typeof window.zxcvbn === 'function') {
            // Estimate locally. Mailseal always decides on submission.
            const compact = value.replace(/[^\p{L}\p{N}]/gu, '').toLowerCase();
            const score = blocked.has(compact) ? 0 :
                window.zxcvbn(Array.from(value).slice(0, 100).join(''), context).score;
            strength.dataset.score = score;
            strength.textContent = score < 3 ? 'Predictable — try unrelated words.' :
                (score === 3 ? 'Strong' : 'Very strong');
        }
    }
    password.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(measure, 180);
    });

    const generate = form.querySelector('#ms-generate');
    const suggestion = form.querySelector('#ms-suggestion');
    const phrase = form.querySelector('#ms-phrase');
    const feedback = form.querySelector('#ms-feedback');
    function maskAll() {
        hide.forEach(mask => mask());
        phrase.textContent = '';
        feedback.textContent = '';
        suggestion.hidden = true;
        generate.hidden = false;
    }
    form.addEventListener('submit', maskAll, true);
    form.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            const open = !suggestion.hidden;
            maskAll();
            if (open) generate.focus();
        }
    });
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) maskAll();
    });
    window.addEventListener('pagehide', maskAll);

    if (!window.isSecureContext || !window.crypto?.getRandomValues ||
        typeof mailsealWords === 'undefined' || mailsealWords.length !== 7776) return;

    const another = form.querySelector('#ms-another');
    const use = form.querySelector('#ms-use');
    function suggest() {
        maskAll();
        // Discard the incomplete final range so every word is equally likely.
        const count = mailsealWords.length;
        const limit = 65536 - (65536 % count);
        const sample = new Uint16Array(1);
        const words = [];
        while (words.length < 6) {
            window.crypto.getRandomValues(sample);
            if (sample[0] < limit) words.push(mailsealWords[sample[0] % count]);
        }
        phrase.textContent = words.join(' ');
        generate.hidden = true;
        suggestion.hidden = false;
        feedback.textContent = 'New suggestion ready.';
        use.focus();
    }
    form.querySelector('#ms-generator').hidden = false;
    generate.addEventListener('click', suggest);
    another.addEventListener('click', suggest);
    form.querySelector('#ms-dismiss').addEventListener('click', () => {
        maskAll();
        generate.focus();
    });
    use.addEventListener('click', () => {
        if (suggestion.hidden) return;
        password.value = confirmation.value = phrase.textContent;
        maskAll();
        measure();
        password.focus();
        feedback.textContent = 'Both new password fields filled. Review before saving.';
    });
});
