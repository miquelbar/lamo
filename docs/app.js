(() => {
    document.querySelectorAll('[role="tablist"]').forEach(tablist => {
        const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));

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
    });

    const canvas = document.getElementById('preview-cpu');
    if (canvas) {
        const readings = [12, 16, 11, 14, 18, 49, 15, 12, 15];
        const styles = getComputedStyle(canvas);
        const accent = styles.getPropertyValue('--accent-hover').trim();
        const gridColor = styles.getPropertyValue('--border-strong').trim();
        const labelColor = styles.getPropertyValue('--muted').trim();

        new ResizeObserver(() => {
            const { width, height } = canvas.getBoundingClientRect();
            if (!width || !height) return;
            const ratio = window.devicePixelRatio || 1;
            canvas.width = Math.round(width * ratio);
            canvas.height = Math.round(height * ratio);
            const ctx = canvas.getContext('2d');
            if (!ctx) return;
            ctx.scale(ratio, ratio);

            const left = 38;
            const right = width - 18;
            const top = 15;
            const bottom = height - 31;
            const x = index => left + index / (readings.length - 1) * (right - left);
            const y = percent => bottom - percent / 50 * (bottom - top);
            ctx.font = '12px system-ui, sans-serif';
            ctx.textBaseline = 'middle';
            ctx.textAlign = 'right';
            ctx.strokeStyle = gridColor;
            ctx.fillStyle = labelColor;

            [0, 25, 50].forEach(tick => {
                ctx.beginPath();
                ctx.moveTo(left, y(tick));
                ctx.lineTo(right, y(tick));
                ctx.stroke();
                ctx.fillText(`${tick}%`, left - 8, y(tick));
            });
            ['00:00', '06:00', '12:00', '18:00', '24:00'].forEach((label, index) => {
                ctx.textAlign = index === 0 ? 'left' : index === 4 ? 'right' : 'center';
                ctx.fillText(label, x(index * 2), height - 12);
            });

            ctx.beginPath();
            ctx.moveTo(left, bottom);
            readings.forEach((value, index) => ctx.lineTo(x(index), y(value)));
            ctx.lineTo(right, bottom);
            ctx.closePath();
            ctx.fillStyle = accent + '24';
            ctx.fill();
            ctx.beginPath();
            readings.forEach((value, index) =>
                index ? ctx.lineTo(x(index), y(value)) : ctx.moveTo(x(index), y(value)));
            ctx.strokeStyle = accent;
            ctx.lineWidth = 2;
            ctx.lineJoin = 'round';
            ctx.stroke();
            ctx.beginPath();
            ctx.arc(x(5), y(readings[5]), 4, 0, Math.PI * 2);
            ctx.fillStyle = accent;
            ctx.fill();
        }).observe(canvas);
    }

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
