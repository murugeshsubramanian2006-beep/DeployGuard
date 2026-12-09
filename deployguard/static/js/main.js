/* DeployGuard client-side form validation and interaction helpers */

(function () {
    "use strict";

    function setFieldError(inputEl, errorEl, message) {
        if (!inputEl || !errorEl) {
            return;
        }
        if (message) {
            inputEl.classList.add("input-error");
            errorEl.textContent = message;
            errorEl.classList.add("visible");
        } else {
            inputEl.classList.remove("input-error");
            errorEl.textContent = "";
            errorEl.classList.remove("visible");
        }
    }

    function initLoginForm() {
        var loginForm = document.getElementById("login-form");
        if (!loginForm) {
            return;
        }

        var usernameInput = document.getElementById("username");
        var passwordInput = document.getElementById("password");
        var usernameError = document.getElementById("username-error");
        var passwordError = document.getElementById("password-error");
        var submitBtn = document.getElementById("login-submit");

        loginForm.addEventListener("submit", function (event) {
            var valid = true;

            if (!usernameInput.value.trim()) {
                setFieldError(usernameInput, usernameError, "Username is required.");
                valid = false;
            } else {
                setFieldError(usernameInput, usernameError, "");
            }

            if (!passwordInput.value) {
                setFieldError(passwordInput, passwordError, "Password is required.");
                valid = false;
            } else {
                setFieldError(passwordInput, passwordError, "");
            }

            if (!valid) {
                event.preventDefault();
                return;
            }

            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = "Signing in...";
            }
        });
    }

    function initRegisterAppForm() {
        var appForm = document.getElementById("register-app-form");
        if (!appForm) {
            return;
        }

        var nameInput = document.getElementById("app-name");
        var pathInput = document.getElementById("app-root-path");
        var nameError = document.getElementById("app-name-error");
        var pathError = document.getElementById("app-root-path-error");
        var submitBtn = document.getElementById("register-app-submit");

        appForm.addEventListener("submit", function (event) {
            var valid = true;

            if (!nameInput.value.trim()) {
                setFieldError(nameInput, nameError, "Application name is required.");
                valid = false;
            } else {
                setFieldError(nameInput, nameError, "");
            }

            if (!pathInput.value.trim()) {
                setFieldError(pathInput, pathError, "Directory path is required.");
                valid = false;
            } else {
                setFieldError(pathInput, pathError, "");
            }

            if (!valid) {
                event.preventDefault();
                return;
            }

            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = "Validating and Registering...";
            }
        });
    }

    function initConfirmModal() {
        var modal = document.getElementById("confirm-modal");
        var forms = document.querySelectorAll(".js-confirm-form");
        if (!modal || !forms.length) {
            return;
        }

        var titleEl = document.getElementById("confirm-modal-title");
        var messageEl = document.getElementById("confirm-modal-message");
        var detailEl = document.getElementById("confirm-modal-detail");
        var noteEl = document.getElementById("confirm-modal-note");
        var cancelBtn = document.getElementById("confirm-modal-cancel");
        var confirmBtn = document.getElementById("confirm-modal-confirm");
        var pendingForm = null;

        function setOptionalText(el, text) {
            if (!el) {
                return;
            }
            el.textContent = text || "";
            el.hidden = !text;
        }

        function closeModal() {
            modal.hidden = true;
            pendingForm = null;
        }

        forms.forEach(function (form) {
            form.addEventListener("submit", function (event) {
                if (form.dataset.confirmed === "true") {
                    return;
                }
                event.preventDefault();
                pendingForm = form;
                titleEl.textContent = form.dataset.confirmTitle || "Confirm Action";
                messageEl.textContent = form.dataset.confirmMessage || "Are you sure?";
                setOptionalText(detailEl, form.dataset.confirmDetail);
                setOptionalText(noteEl, form.dataset.confirmNote);
                confirmBtn.textContent = form.dataset.confirmLabel || "Confirm";
                confirmBtn.className =
                    "btn " + (form.dataset.confirmVariant === "danger" ? "btn-danger" : "btn-primary");
                confirmBtn.disabled = false;
                modal.hidden = false;
                cancelBtn.focus();
            });
        });

        cancelBtn.addEventListener("click", closeModal);

        confirmBtn.addEventListener("click", function () {
            var form = pendingForm;
            if (!form) {
                closeModal();
                return;
            }
            form.dataset.confirmed = "true";
            confirmBtn.disabled = true;

            var loadingLabel = form.dataset.loadingLabel || "Processing...";
            form.querySelectorAll("button[type='submit']").forEach(function (btn) {
                btn.disabled = true;
                btn.textContent = loadingLabel;
            });

            var showEl = form.dataset.loadingShow && document.getElementById(form.dataset.loadingShow);
            var hideEl = form.dataset.loadingHide && document.getElementById(form.dataset.loadingHide);
            if (showEl) {
                showEl.hidden = false;
            }
            if (hideEl) {
                hideEl.hidden = true;
            }

            modal.hidden = true;
            pendingForm = null;
            form.submit();
        });

        modal.addEventListener("click", function (event) {
            if (event.target === modal) {
                closeModal();
            }
        });

        document.addEventListener("keydown", function (event) {
            if (event.key === "Escape" && !modal.hidden) {
                closeModal();
            }
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        initLoginForm();
        initRegisterAppForm();
        initConfirmModal();
    });
})();
