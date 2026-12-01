(() => {
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));

    function activateTab(nextTab, moveFocus = false) {
        tabs.forEach((tab) => {
            const isActive = tab === nextTab;
            tab.setAttribute('aria-selected', String(isActive));
            tab.tabIndex = isActive ? 0 : -1;
            const panelId = tab.getAttribute('aria-controls');
            const panel = panelId ? document.getElementById(panelId) : null;
            if (panel) {
                panel.hidden = !isActive;
            }
        });
        if (moveFocus) {
            nextTab.focus();
        }
    }

    tabs.forEach((tab, index) => {
        tab.addEventListener('click', () => activateTab(tab));
        tab.addEventListener('keydown', (event) => {
            let targetIndex = null;
            if (event.key === 'ArrowRight') {
                targetIndex = (index + 1) % tabs.length;
            } else if (event.key === 'ArrowLeft') {
                targetIndex = (index - 1 + tabs.length) % tabs.length;
            } else if (event.key === 'Home') {
                targetIndex = 0;
            } else if (event.key === 'End') {
                targetIndex = tabs.length - 1;
            }
            if (targetIndex !== null) {
                event.preventDefault();
                activateTab(tabs[targetIndex], true);
            }
        });
    });

    const copyBtn = document.getElementById('copy-setup');
    const setupCode = document.getElementById('setup-code');
    const copyStatus = document.getElementById('copy-status');

    if (copyBtn && setupCode && copyStatus) {
        let resetTimer = null;
        copyBtn.addEventListener('click', async () => {
            const text = setupCode.textContent || '';
            try {
                await navigator.clipboard.writeText(text);
                copyBtn.textContent = 'Copied';
                copyBtn.dataset.copied = 'true';
                copyStatus.textContent = 'Commands copied to clipboard';
            } catch {
                copyStatus.textContent = 'Select the code block to copy';
            }
            if (resetTimer) {
                clearTimeout(resetTimer);
            }
            resetTimer = setTimeout(() => {
                copyBtn.textContent = 'Copy';
                delete copyBtn.dataset.copied;
                copyStatus.textContent = '';
            }, 2400);
        });
    }
})();
