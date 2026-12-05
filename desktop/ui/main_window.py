"""Main window, guided Home and backward-compatible advanced navigation.

Future views must be QWidget subclasses with the constructor:
    def __init__(self, context: DesktopContext, parent: QWidget | None = None)

and must be named as defined in EXTERNAL_VIEWS. They are loaded when the
application starts; missing modules show an honest placeholder.
"""

from importlib import import_module
from importlib.util import find_spec

from PySide6.QtCore import QSize, Qt, QThread, Slot
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QMainWindow, QMessageBox, QPushButton, QStackedWidget,
    QVBoxLayout, QWidget,
)

from desktop.context import DesktopContext
from desktop.profile_selection import guided_profiles
from desktop.ui.theme import COLORS, icon, named
from desktop.ui.views.home_view import HomeView
from desktop.ui.views.settings_view import SettingsView


NAVIGATION = [
    ("home", "Home", "home", "Quick actions and local environment status"),
    ("documents", "Documents", "folder", "Browse local documents"),
    ("crypto", "Encrypt / Decrypt", "lock", "Protect and recover files"),
    ("signatures", "Signatures", "signature", "Verify signed containers"),
    ("keys", "My Keys", "key", "Identities, key status, and backups"),
    ("settings", "Settings", "settings", "Local storage and preferences"),
]

# Contract: filename, import path, exported QWidget subclass and responsible team member.
EXTERNAL_VIEWS = {
    "documents": ("desktop.ui.views.documents_view", "DocumentsView", "Jonathan"),
    "crypto": ("desktop.ui.views.crypto_view", "CryptoView", "Jonathan"),
    "signatures": ("desktop.ui.views.signatures_view", "SignaturesView", "Jesús"),
    "keys": ("desktop.ui.views.keys_view", "KeysView", "Yuki"),
}


class PlaceholderView(QWidget):
    """Visible and navigable until a teammate delivers the real page."""

    def __init__(self, page_name: str, assignee: str, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(12)
        label = QLabel(page_name)
        label.setObjectName("HeroTitle")
        layout.addWidget(label)
        status = QLabel(f"Module in development · Assigned to: {assignee}")
        status.setObjectName("MutedText")
        layout.addWidget(status)
        info = QLabel(
            "This section is not connected yet. "
            "The actual view will appear once the team module is integrated."
        )
        info.setWordWrap(True)
        info.setObjectName("MutedText")
        layout.addWidget(info)
        layout.addStretch()


class FailedView(QWidget):
    """Show a real integration failure, not an apparently complete feature."""

    def __init__(self, page_name: str, detail: str, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        title = QLabel(f"Unable to load: {page_name}")
        title.setObjectName("SectionTitle")
        details = QLabel(detail)
        details.setWordWrap(True)
        details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details.setObjectName("MutedText")
        layout.addWidget(title)
        layout.addWidget(details)
        layout.addStretch()


class MainWindow(QMainWindow):
    def __init__(self, context: DesktopContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.context = context
        self.setWindowTitle("Secure Document Vault")
        self.setMinimumSize(920, 610)
        self.resize(1180, 760)
        self._page_indices: dict[str, int] = {}
        self._nav_buttons: dict[str, QPushButton] = {}
        self._pages: dict[str, QWidget] = {}
        self._advanced_buttons: list[QPushButton] = []
        self._guided_thread: QThread | None = None
        self._guided_worker = None
        self._guided_operation = ""

        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)
        horizontal = QHBoxLayout(root)
        horizontal.setContentsMargins(0, 0, 0, 0)
        horizontal.setSpacing(0)

        sidebar = self._make_sidebar()
        horizontal.addWidget(sidebar)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        topbar = named(QFrame(), "Topbar")
        topbar_layout = QVBoxLayout(topbar)
        topbar_layout.setContentsMargins(28, 17, 28, 17)
        topbar_layout.setSpacing(3)
        self.page_title = named(QLabel(), "PageTitle")
        self.page_subtitle = named(QLabel(), "PageSubtitle")
        topbar_layout.addWidget(self.page_title)
        topbar_layout.addWidget(self.page_subtitle)
        right_layout.addWidget(topbar)

        self.stack = QStackedWidget()
        right_layout.addWidget(self.stack, 1)
        horizontal.addWidget(right, 1)

        self._install_views()
        self.context.profiles_changed.connect(self._sync_guided_profiles)
        self.context.vault_lock_requested.connect(self._clear_guided_profiles)
        self.context.data_dir_changed.connect(self._clear_guided_profiles)
        home = self._pages.get("home")
        if isinstance(home, HomeView):
            home.stage_changed.connect(self._on_home_stage_changed)
            home.protect_view.protect_requested.connect(self._start_guided_protect)
            home.open_view.open_requested.connect(self._start_guided_open)
        self._sync_guided_profiles()
        self.navigate("home")

    def _make_sidebar(self) -> QFrame:
        bar = named(QFrame(), "Sidebar")
        bar.setFixedWidth(250)
        layout = QVBoxLayout(bar)
        layout.setContentsMargins(15, 23, 15, 20)
        layout.setSpacing(9)

        brand_line = QHBoxLayout()
        brand_icon = QLabel()
        brand_icon.setPixmap(icon("shield", COLORS["accent"], 29).pixmap(29, 29))
        brand = named(QLabel("Secure Document Vault"), "BrandName")
        brand.setWordWrap(True)
        brand_line.addWidget(brand_icon)
        brand_line.addWidget(brand, 1)
        layout.addLayout(brand_line)
        layout.addSpacing(33)

        section = named(QLabel("NAVIGATION"), "SidebarSection")
        layout.addWidget(section)
        layout.addSpacing(4)

        for page_id, label, symbol, _subtitle in NAVIGATION:
            if page_id == "documents":
                self.advanced_toggle = QPushButton("Advanced tools · Legacy")
                self.advanced_toggle.setObjectName("SecondaryButton")
                self.advanced_toggle.setCheckable(True)
                self.advanced_toggle.setChecked(False)
                self.advanced_toggle.clicked.connect(self._toggle_advanced)
                layout.addWidget(self.advanced_toggle)
            if page_id == "settings":
                layout.addStretch(1)
                layout.addSpacing(12)
            button = QPushButton("Security & Recovery" if page_id == "keys" else label)
            button.setObjectName("NavigationButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setIcon(icon(symbol))
            button.setIconSize(QSize(20, 20))
            button.setMinimumHeight(46)
            button.clicked.connect(lambda _checked=False, name=page_id: self.navigate(name))
            layout.addWidget(button)
            self._nav_buttons[page_id] = button
            if page_id in {"documents", "crypto", "signatures"}:
                self._advanced_buttons.append(button)
                button.setVisible(False)

        footnote = QLabel("Secure Document Vault  ·  Desktop Edition")
        footnote.setObjectName("MutedText")
        footnote.setStyleSheet("font-size:11px;")
        layout.addWidget(footnote)
        return bar

    def _toggle_advanced(self, checked: bool) -> None:
        for button in self._advanced_buttons:
            button.setVisible(checked)

    def _install_views(self) -> None:
        for page_id, label, _symbol, _subtitle in NAVIGATION:
            if page_id == "home":
                view = HomeView(self.context, self.stack)
                view.navigate_requested.connect(self.navigate)
            elif page_id == "settings":
                view = SettingsView(self.context, self.stack)
            else:
                view = self._external_view(page_id, label)
            self._page_indices[page_id] = self.stack.addWidget(view)
            self._pages[page_id] = view

        # Yuki's KeysView emits after successful unlock, create, rotate,
        # revoke and restore; passwords never go through these signals.
        keys_page = self._pages.get("keys")
        if keys_page is not None and hasattr(keys_page, "operation_completed"):
            keys_page.operation_completed.connect(self._on_key_operation_completed)

        documents_page = self._pages.get("documents")
        if documents_page is not None and hasattr(documents_page, "send_to_crypto"):
            documents_page.send_to_crypto.connect(self._on_send_to_crypto)

    def _on_key_operation_completed(self, _operation: str, _result: object) -> None:
        self.context.profiles_changed.emit()

    def _on_home_stage_changed(self, stage: str) -> None:
        if stage in {"protect", "open"}:
            self._sync_guided_profiles()
        if self.current_page == "home":
            headings = {
                "home": ("Home", "Quick actions and local environment status"),
                "onboarding": ("Welcome", "Set up your local secure vault"),
                "protect": ("Protect a File", "Secure sharing in three guided steps"),
                "open": ("Open a Protected File", "Verify the document and recover its contents"),
            }
            title, subtitle = headings[stage]
            self.page_title.setText(title)
            self.page_subtitle.setText(subtitle)

    def _clear_guided_profiles(self, *_args) -> None:
        self.context.select_profile(None)
        home = self._pages.get("home")
        if isinstance(home, HomeView):
            home.protect_view.set_profiles([])
            home.open_view.set_profiles([])

    def _sync_guided_profiles(self) -> None:
        """Bridge authenticated KeyService names into non-secret UI controls.

        No registry passwords are copied to DesktopContext or a wizard.
        KeysView._keys() is Yuki's existing *transient* KeyService factory;
        this integration does not change his service or view files.
        """
        home = self._pages.get("home")
        keys_page = self._pages.get("keys")
        if not isinstance(home, HomeView):
            return
        if not getattr(keys_page, "unlocked", False):
            self._clear_guided_profiles()
            return
        try:
            # Read the authenticated registry fresh; a stale in-memory table is
            # not enough to authorize candidate profiles after a key change.
            key_service = keys_page._keys()
            entries = keys_page._service.list_keys()
            choices = guided_profiles(key_service, entries)
        except Exception:
            self._clear_guided_profiles()
            warning = "Unable to load authenticated profiles. Check the vault in Security & Recovery."
            home.protect_view.set_profiles([], error_message=warning)
            home.open_view.set_profiles([], error_message=warning)
            return
        home.protect_view.set_profiles(
            list(choices.protect), recipient_profiles=list(choices.recipients),
            preserve_selection=True
        )
        home.open_view.set_profiles(list(choices.open), preserve_selection=True)
        # If the previously selected profile is now revoked / unavailable,
        # remove the shared non-secret preference as well.
        if (self.context.active_profile and
                self.context.active_profile not in set(choices.protect) | set(choices.open)):
            self.context.select_profile(None)

    @Slot(dict)
    def _start_guided_protect(self, params: dict) -> None:
        self._launch_guided_operation("protect", params)

    @Slot(dict)
    def _start_guided_open(self, params: dict) -> None:
        self._launch_guided_operation("open", params)

    def _guided_view(self, operation: str):
        home = self._pages.get("home")
        if not isinstance(home, HomeView):
            return None
        return home.protect_view if operation == "protect" else home.open_view

    def _launch_guided_operation(self, operation: str, params: dict) -> None:
        """Submit a real VaultService job without exposing any keys in the GUI."""
        view = self._guided_view(operation)
        if view is None:
            return
        if self.context.crypto_busy or (
            self._guided_thread is not None and self._guided_thread.isRunning()
        ):
            view.set_operation_status("Another cryptographic operation is already running.")
            return
        keys_page = self._pages.get("keys")
        service = getattr(keys_page, "_service", None)
        if service is None:
            view.set_operation_status("Unlock the vault in Security & Recovery first.")
            return
        try:
            if service.data_dir.resolve() != self.context.data_dir.resolve():
                raise ValueError("Vault folder changed. Unlock the correct vault first.")
            service.list_keys()  # Re-authenticate the registry before starting.
            # Recheck the untrusted paths immediately before handing off work.
            from desktop.guided_operations import prepare_open_operation, prepare_protect_operation
            if operation == "protect":
                params = prepare_protect_operation(
                    params["input_path"], params["signer_profile"],
                    params["recipient_profiles"][1], params["output_path"],
                    self.context.data_dir,
                )
            else:
                params = prepare_open_operation(
                    params["container_path"], params["recipient_profile"],
                    params["output_path"], self.context.data_dir,
                )
        except (ValueError, KeyError, IndexError, OSError) as exc:
            view.set_operation_status(f"Cannot start operation: {exc}")
            return
        except Exception as exc:
            view.set_operation_status(f"Vault authentication failed: {exc}")
            return

        from desktop.workers.crypto_worker import CryptoWorker
        worker = CryptoWorker(service, operation, params)
        thread = QThread(self)
        worker.moveToThread(thread)
        worker.password_requested.connect(self._on_guided_password_requested)
        worker.progress.connect(self._on_guided_progress)
        worker.finished.connect(self._on_guided_finished)
        worker.error.connect(self._on_guided_error)
        worker.finished.connect(thread.quit)
        worker.error.connect(thread.quit)
        thread.started.connect(worker.run)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(self._on_guided_thread_finished)
        self._guided_operation = operation
        self._guided_thread = thread
        self._guided_worker = worker
        self._set_guided_busy(True)
        view.set_operation_status("Processing... You may be asked for your key password.")
        thread.start()

    def _set_guided_busy(self, busy: bool) -> None:
        self.context.set_crypto_busy(busy)
        home = self._pages.get("home")
        if isinstance(home, HomeView):
            home.protect_view.set_busy(busy)
            home.open_view.set_busy(busy)

    @Slot(dict)
    def _on_guided_password_requested(self, entry: dict) -> None:
        """Qt dialog always runs in the GUI thread, never inside CryptoWorker."""
        worker = self._guided_worker
        if worker is None:
            return
        from desktop.ui.dialogs.password_dialog import ask_password
        name = str(entry.get("user_id", "profile"))
        algorithm = str(entry.get("algorithm", "key"))
        key_id = str(entry.get("key_id", ""))[:12]
        password = ask_password(
            self, "Unlock key", f"Password for {name} ({algorithm}, {key_id}):"
        )
        if password is None:
            worker.cancel_password()
        else:
            worker.submit_password(password)
        del password

    @Slot(int, str)
    def _on_guided_progress(self, _percent: int, message: str) -> None:
        view = self._guided_view(self._guided_operation)
        if view is not None:
            view.set_operation_status(message)

    @Slot(object)
    def _on_guided_finished(self, result: object) -> None:
        view = self._guided_view(self._guided_operation)
        self._set_guided_busy(False)
        if view is not None:
            destination = result.get("output_path", "") if isinstance(result, dict) else ""
            label = "Protected file saved" if self._guided_operation == "protect" else "Verified and recovered file saved"
            view.set_operation_status(f"{label}: {destination}")

    @Slot(str, str)
    def _on_guided_error(self, code: str, message: str) -> None:
        view = self._guided_view(self._guided_operation)
        self._set_guided_busy(False)
        if view is not None:
            view.set_operation_status(
                "Operation cancelled." if code == "cancelled" else
                f"Operation rejected ({code}): {message}"
            )

    @Slot()
    def _on_guided_thread_finished(self) -> None:
        self._guided_worker = None
        thread = self._guided_thread
        self._guided_thread = None
        self._guided_operation = ""
        if thread is not None:
            thread.deleteLater()
        self._set_guided_busy(False)

    def closeEvent(self, event) -> None:
        # Do not destroy an in-flight worker or misleadingly claim cancellation.
        if self._guided_thread is not None and self._guided_thread.isRunning():
            event.ignore()
            QMessageBox.warning(
                self, "Operation in progress", "Finish the current file operation before closing the application."
            )
            return
        super().closeEvent(event)

    def _on_send_to_crypto(self, path: object) -> None:
        self.navigate("crypto")
        crypto_page = self._pages.get("crypto")
        if crypto_page is not None and hasattr(crypto_page, "set_input_file"):
            crypto_page.set_input_file(path)

    def _external_view(self, page_id: str, label: str) -> QWidget:
        module_name, class_name, assignee = EXTERNAL_VIEWS[page_id]
        if find_spec(module_name) is None:
            return PlaceholderView(label, assignee, self.stack)
        try:
            page_class = getattr(import_module(module_name), class_name)
            view = page_class(self.context, self.stack)
            if not isinstance(view, QWidget):
                raise TypeError(f"{class_name} must be a QWidget subclass")
            return view
        except Exception as exc:
            return FailedView(label, f"Check {module_name}.{class_name}: {exc}", self.stack)

    def navigate(self, page_id: str) -> None:
        """Shared navigation API; keep guided operations on-screen while busy."""
        if self._guided_thread is not None and self._guided_thread.isRunning():
            return
        if page_id not in self._page_indices:
            raise ValueError(f"Unknown navigation page: {page_id}")
        self.stack.setCurrentIndex(self._page_indices[page_id])
        if page_id in {"documents", "crypto", "signatures"} and not self.advanced_toggle.isChecked():
            self.advanced_toggle.setChecked(True)
            self._toggle_advanced(True)
        if page_id == "home":
            self._sync_guided_profiles()
            home = self._pages.get("home")
            if isinstance(home, HomeView):
                home.show_stage("home" if self.context.registry_exists else "onboarding")
        for key, button in self._nav_buttons.items():
            button.setChecked(key == page_id)
        for key, label, _symbol, subtitle in NAVIGATION:
            if key == page_id:
                self.page_title.setText(label)
                self.page_subtitle.setText(subtitle)
                break
        if page_id == "home":
            home = self._pages.get("home")
            if isinstance(home, HomeView):
                self._on_home_stage_changed(home.current_stage)

    @property
    def current_page(self) -> str:
        index = self.stack.currentIndex()
        return next(name for name, position in self._page_indices.items() if position == index)