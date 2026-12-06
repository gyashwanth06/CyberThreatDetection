/* Shared UI helpers */
window.CT = {
    colors: {
        normal: '#16a34a',
        dos: '#dc2626',
        malware: '#7c3aed',
        phishing: '#ea580c',
        suspicious: '#ca8a04',
        high: '#dc2626',
        medium: '#ea580c',
        low: '#eab308',
        blue: '#2563eb',
        cyan: '#06b6d4',
        slate: '#94a3b8'
    }
};

if (window.Chart) {
    Chart.defaults.font.family = '"Inter","Segoe UI",system-ui,sans-serif';
    Chart.defaults.font.size = 12;
    Chart.defaults.color = '#64748b';
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.boxWidth = 8;
    Chart.defaults.maintainAspectRatio = false;
}

document.addEventListener('DOMContentLoaded', () => {
    // Drag & drop upload zone
    const zone = document.getElementById('dropzone');
    const input = document.getElementById('fileInput');
    if (zone && input) {
        const label = document.getElementById('fileName');
        const show = () => {
            if (input.files.length) {
                const f = input.files[0];
                label.innerHTML = '<i class="bi bi-file-earmark-text me-1"></i><b>' + f.name + '</b> · ' +
                    (f.size / 1024).toFixed(1) + ' KB';
                document.getElementById('uploadBtn').disabled = false;
            }
        };
        zone.addEventListener('click', () => input.click());
        input.addEventListener('change', show);
        ['dragenter', 'dragover'].forEach(e => zone.addEventListener(e, ev => {
            ev.preventDefault();
            zone.classList.add('drag');
        }));
        ['dragleave', 'drop'].forEach(e => zone.addEventListener(e, ev => {
            ev.preventDefault();
            zone.classList.remove('drag');
        }));
        zone.addEventListener('drop', ev => {
            input.files = ev.dataTransfer.files;
            show();
        });
    }

    // Buttons that trigger long-running work show a spinner
    document.querySelectorAll('form[data-busy]').forEach(f => f.addEventListener('submit', () => {
        const b = f.querySelector('button[type=submit]');
        if (b) {
            b.disabled = true;
            b.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>' + f.dataset.busy;
        }
    }));

    // Confirm dialogs
    document.querySelectorAll('form[data-confirm]').forEach(f => f.addEventListener('submit', ev => {
        if (!confirm(f.dataset.confirm)) ev.preventDefault();
    }));
});

document.addEventListener('DOMContentLoaded', () => {
    if (window.bootstrap) document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(el => new bootstrap.Tooltip(el));
});
