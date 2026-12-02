// The server checks the login and the roles (see server.js).
// This file only shows the server's error message and the show/hide password button.
const error = new URLSearchParams(window.location.search).get("error");
const message = document.getElementById("message");
if (error && message) {
  message.textContent = error;
}

const toggle = document.getElementById("toggle-pw");
const passwordInput = document.getElementById("password");
if (toggle && passwordInput) {
  toggle.addEventListener("click", function () {
    const show = passwordInput.type === "password";
    passwordInput.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
  });
}
