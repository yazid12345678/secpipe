document.addEventListener("DOMContentLoaded", function () {
  var form = document.getElementById("scanform");
  if (!form) return;
  form.addEventListener("submit", function () {
    var btn = document.getElementById("go");
    btn.disabled = true;
    btn.textContent = "Memindai... (run pertama bisa 1 menit)";
  });
});
