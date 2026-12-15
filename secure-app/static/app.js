document.addEventListener("DOMContentLoaded", () => {
  // Vault parolunu goster/gizlet duymesi
  document.querySelectorAll(".js-toggle-secret").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const input = document.getElementById(targetId);
      if (!input) return;

      if (input.type === "password") {
        input.type = "text";
        btn.textContent = "Gizlət";
      } else {
        input.type = "password";
        btn.textContent = "Parolu göstər";
      }
    });
  });

  // Parolu bufera kopyala
  document.querySelectorAll(".js-copy-secret").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-target");
      const input = document.getElementById(targetId);
      if (!input) return;

      try {
        await navigator.clipboard.writeText(input.value);
        const original = btn.textContent;
        btn.textContent = "Kopyalandı!";
        setTimeout(() => {
          btn.textContent = original;
        }, 1500);
      } catch (_err) {
        input.type = "text";
        input.select();
        document.execCommand("copy");
        input.type = "password";
      }
    });
  });

  // Silme tesdiqi (inline onsubmit yerine CSP uyumlu dinleyici)
  document.querySelectorAll(".js-confirm-delete").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm") || "Bu qeydi silmək istədiyinizə əminsiniz?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  // Daxili parol generatoru (serverde secrets modulu ile yaradilir)
  const genBtn = document.getElementById("js-generate-password");
  if (genBtn) {
    genBtn.addEventListener("click", async () => {
      const passwordInput = document.getElementById("password");
      const lengthInput = document.getElementById("gen-length");
      const upperInput = document.getElementById("gen-upper");
      const digitsInput = document.getElementById("gen-digits");
      const symbolsInput = document.getElementById("gen-symbols");

      const params = new URLSearchParams({
        length: lengthInput ? lengthInput.value : "16",
        upper: upperInput && upperInput.checked ? "1" : "0",
        digits: digitsInput && digitsInput.checked ? "1" : "0",
        symbols: symbolsInput && symbolsInput.checked ? "1" : "0",
      });

      genBtn.disabled = true;
      const oldText = genBtn.textContent;
      genBtn.textContent = "Yaradılır...";

      try {
        const res = await fetch(`/api/generate-password?${params.toString()}`, {
          method: "GET",
          credentials: "same-origin",
        });
        if (res.status === 401) {
          window.location.href = "/login?expired=1";
          return;
        }
        if (!res.ok) {
          throw new Error("Sorğu uğursuz oldu");
        }
        const data = await res.json();
        if (passwordInput && data.password) {
          passwordInput.value = data.password;
          passwordInput.type = "text";
          const toggleBtn = document.getElementById("js-toggle-form-password");
          if (toggleBtn) {
            toggleBtn.textContent = "Gizlət";
          }
        }
      } catch (_err) {
        window.alert("Parol yaradılarkən xəta baş verdi.");
      } finally {
        genBtn.disabled = false;
        genBtn.textContent = oldText;
      }
    });
  }

  // Sessiya geriye sayim gostericisi (5 deqiqe = 300 saniye)
  const timerEl = document.getElementById("js-session-timer");
  if (timerEl) {
    let remaining = parseInt(timerEl.getAttribute("data-seconds") || "300", 10);
    const renderTimer = () => {
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      timerEl.textContent = `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    };
    renderTimer();
    const interval = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(interval);
        timerEl.textContent = "00:00";
        window.location.href = "/login?expired=1";
        return;
      }
      renderTimer();
    }, 1000);
  }
});
