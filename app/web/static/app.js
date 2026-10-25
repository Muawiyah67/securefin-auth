
// All JavaScript stays in this file to follow the Content Security Policy.
document.addEventListener("DOMContentLoaded", function () {

  // Show or hide password fields
  var toggle = document.querySelector("[data-toggle-password]");

  if (toggle) {
    toggle.addEventListener("change", function () {
      document.querySelectorAll("input[data-pw]").forEach(function (input) {
        input.type = toggle.checked ? "text" : "password";
      });
    });
  }

  // Update the password strength indicator as the user types.
  // The server still performs the final password validation.
  var pw = document.querySelector("input[data-strength]");

  if (pw) {
    var SEQS = [
      "abcdefghijklmnopqrstuvwxyz",
      "0123456789",
      "qwertyuiop",
      "asdfghjkl",
      "zxcvbnm"
    ];

    var FRAGS = [
      "password",
      "passw0rd",
      "qwerty",
      "letmein",
      "iloveyou",
      "changeme",
      "trustno1",
      "welcome1",
      "admin12"
    ];

    var hasSeq = function (text) {
      return SEQS.some(function (seq) {
        var reversed = seq.split("").reverse().join("");

        return [seq, reversed].some(function (sequence) {
          for (var i = 0; i + 4 <= sequence.length; i++) {
            if (text.indexOf(sequence.substr(i, 4)) !== -1) {
              return true;
            }
          }

          return false;
        });
      });
    };

    var strength = function (value) {
      if (!value) return 0;

      // Check which types of characters the password contains.
      var classes = [
        /[a-z]/,
        /[A-Z]/,
        /\d/,
        /[^A-Za-z0-9]/
      ].filter(function (rule) {
        return rule.test(value);
      }).length;

      var unique = new Set(value.split("")).size;

      var score =
        Math.min(value.length / 20, 1) * 0.5 +
        (classes / 4) * 0.3 +
        Math.min(unique / 12, 1) * 0.2;

      // Passwords shorter than 12 characters cannot score highly.
      if (value.length < 12) {
        score = Math.min(score, 0.35);
      }

      var lower = value.toLowerCase();
      var flat = lower.replace(/[^a-z0-9]/g, "");

      var common = FRAGS.some(function (fragment) {
        return flat.indexOf(fragment) !== -1;
      });

      // Repeated characters, predictable sequences and common words
      // reduce the strength score.
      if (/(.)\1{3,}/.test(value) || hasSeq(lower) || common) {
        score = Math.min(score, 0.3);
      }

      return score;
    };

    var bar = document.getElementById("meter-bar");
    var label = document.getElementById("meter-label");

    pw.addEventListener("input", function () {
      var value = pw.value;
      var score = strength(value);

      var color =
        score < 0.5
          ? "#f87171"
          : score < 0.75
            ? "#fbbf24"
            : "#34d399";

      bar.style.width =
        Math.max(Math.round(score * 100), value ? 6 : 0) + "%";

      bar.style.background = color;
      label.style.color = color;

      label.textContent = !value
        ? ""
        : score < 0.5
          ? "Weak"
          : score < 0.75
            ? "Okay"
            : "Strong";
    });
  }

  // Allow only digits in the six-digit authentication code field.
  document.querySelectorAll("input[data-code]").forEach(function (input) {
    input.addEventListener("input", function () {
      input.value = input.value.replace(/\D/g, "").slice(0, 6);
    });
  });

  // Display the remaining session time.
  // The server is responsible for enforcing session expiry.
  var timer = document.getElementById("timer");

  if (timer) {
    var remaining = parseInt(timer.dataset.remaining, 10);

    var tick = function () {
      if (remaining <= 0) {
        window.location.href = "/login";
        return;
      }

      var minutes = String(Math.floor(remaining / 60)).padStart(2, "0");
      var seconds = String(remaining % 60).padStart(2, "0");

      timer.textContent =
        "Session expires in " + minutes + ":" + seconds;

      timer.classList.toggle("warn", remaining < 60);

      remaining -= 1;
    };

    tick();
    setInterval(tick, 1000);
  }
});
