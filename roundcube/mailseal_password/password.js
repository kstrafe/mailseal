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

    const maskAll = () => hide.forEach(mask => mask());
    form.addEventListener('submit', maskAll, true);
    form.addEventListener('keydown', event => {
        if (event.key === 'Escape') maskAll();
    });
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) maskAll();
    });
    window.addEventListener('pagehide', maskAll);
});
