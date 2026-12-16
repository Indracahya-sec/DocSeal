// DocSeal Web UI — perilaku kecil di sisi klien (offline, tanpa dependensi).
(function () {
    "use strict";

    // Konfirmasi untuk aksi yang sulit dibatalkan: <form data-confirm="Pesan?">
    // Validasi pencocokan passphrase: <input data-match="id-input-asal">
    // Status loading: setiap tombol submit dinonaktifkan setelah form dikirim.
    document.addEventListener("submit", function (event) {
        var form = event.target;
        if (!(form instanceof HTMLFormElement)) return;

        var message = form.getAttribute("data-confirm");
        if (message && !window.confirm(message)) {
            event.preventDefault();
            return;
        }

        var button = event.submitter || form.querySelector('button[type="submit"], button:not([type])');
        if (!button) return;

        // Form unduhan (file attachment) tidak memicu navigasi, jadi tombol dipulihkan setelah jeda.
        var isDownload = form.hasAttribute("data-download");
        var original = button.textContent;
        button.setAttribute("data-label", original);
        button.setAttribute("aria-busy", "true");
        button.textContent = button.getAttribute("data-loading") || "Memproses…";
        // Dinonaktifkan setelah event selesai agar nilai tombol tetap ikut terkirim.
        setTimeout(function () { button.disabled = true; }, 0);

        if (isDownload) {
            setTimeout(function () {
                button.disabled = false;
                button.removeAttribute("aria-busy");
                button.textContent = original;
            }, 3000);
        }
    });

    document.querySelectorAll("input[data-match]").forEach(function (confirmInput) {
        var source = document.getElementById(confirmInput.getAttribute("data-match"));
        if (!source) return;
        var check = function () {
            confirmInput.setCustomValidity(
                confirmInput.value && confirmInput.value !== source.value
                    ? "Passphrase konfirmasi tidak sama."
                    : ""
            );
        };
        source.addEventListener("input", check);
        confirmInput.addEventListener("input", check);
    });

    // Batas ukuran file dicek di browser agar pengguna tidak menunggu unggahan yang pasti ditolak server.
    document.querySelectorAll("input[type=file][data-max-bytes]").forEach(function (input) {
        var limit = parseInt(input.getAttribute("data-max-bytes"), 10);
        input.addEventListener("change", function () {
            var file = input.files && input.files[0];
            var tooBig = file && file.size > limit;
            input.setCustomValidity(
                tooBig ? "File terlalu besar (" + (file.size / 1048576).toFixed(1) + " MB). Maksimal " + Math.round(limit / 1048576) + " MB." : ""
            );
            if (tooBig) input.reportValidity();
        });
    });

    // Halaman dipulihkan dari bfcache (tombol Back): aktifkan kembali tombol.
    window.addEventListener("pageshow", function (event) {
        if (!event.persisted) return;
        document.querySelectorAll('button[aria-busy="true"]').forEach(function (button) {
            button.disabled = false;
            button.removeAttribute("aria-busy");
            button.textContent = button.getAttribute("data-label") || button.textContent;
        });
    });
})();
