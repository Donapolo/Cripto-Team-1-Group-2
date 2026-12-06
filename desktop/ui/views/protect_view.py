"""Guided document protection; cryptography executes in VaultService via worker."""

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QStackedWidget, QVBoxLayout, QWidget,
)

from desktop.context import DesktopContext
from desktop.file_selection import (
    check_output_target, check_protect_source, suggested_protected_name,
)
from desktop.ui.theme import named


class ProtectView(QWidget):
    back_requested = Signal()
    navigate_requested = Signal(str)
    protect_requested = Signal(dict)

    def __init__(self, context: DesktopContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.context = context
        self.steps = QStackedWidget()
        self._profiles: list[str] = []
        self._recipient_profiles: list[str] = []
        self._busy = False
        self._completed_output: Path | None = None
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 24, 26, 24)
        root.setSpacing(14)
        root.addWidget(named(QLabel("Protect a File"), "HeroTitle"))
        subtitle = named(QLabel("A simple, guided process. Signing and protection will be automatic."), "MutedText")
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)
        self.progress_label = named(QLabel("Step 1 of 3 · Select a file"), "SectionTitle")
        root.addWidget(self.progress_label)
        root.addWidget(self.steps, 1)
        self._build_file_step()
        self._build_recipients_step()
        self._build_review_step()

        nav = QHBoxLayout()
        self.cancel_button = named(QPushButton("Back to Home"), "SecondaryButton")
        self.cancel_button.clicked.connect(lambda _checked=False: self.back_requested.emit())
        nav.addWidget(self.cancel_button)
        nav.addStretch(1)
        self.previous_button = named(QPushButton("Previous"), "SecondaryButton")
        self.previous_button.clicked.connect(self.previous_step)
        nav.addWidget(self.previous_button)
        self.next_button = named(QPushButton("Next"), "PrimaryButton")
        self.next_button.clicked.connect(self.next_step)
        nav.addWidget(self.next_button)
        root.addLayout(nav)
        self.context.data_dir_changed.connect(self._on_data_dir_changed)
        self.context.active_profile_changed.connect(self._on_active_profile_changed)
        self._refresh()

    def _panel(self, heading: str, guidance: str) -> QVBoxLayout:
        panel = named(QFrame(), "InfoPanel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)
        layout.addWidget(named(QLabel(heading), "SectionTitle"))
        note = named(QLabel(guidance), "MutedText")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.steps.addWidget(panel)
        return layout

    def _build_file_step(self) -> None:
        layout = self._panel("Choose the document", "Select the local file you want to protect. Your original file will not be modified.")
        row = QHBoxLayout()
        self.source_input = QLineEdit()
        self.source_input.setObjectName("ProtectSourceInput")
        self.source_input.setPlaceholderText("No file selected")
        self.source_input.setReadOnly(True)
        row.addWidget(self.source_input, 1)
        self.source_browse_button = named(QPushButton("Browse..."), "SecondaryButton")
        self.source_browse_button.clicked.connect(self.browse_source)
        row.addWidget(self.source_browse_button)
        layout.addLayout(row)
        self.file_status_label = named(QLabel(), "MutedText")
        self.file_status_label.setWordWrap(True)
        layout.addWidget(self.file_status_label)
        layout.addStretch()

    def _build_recipients_step(self) -> None:
        layout = self._panel(
            "Choose who can open this file",
            "Choose yourself and at least one other person. The app automatically uses the appropriate signing and access keys.",
        )
        layout.addWidget(QLabel("Your profile"))
        self.owner_combo = QComboBox()
        self.owner_combo.setObjectName("ProtectOwner")
        self.owner_combo.currentIndexChanged.connect(self._on_owner_changed)
        layout.addWidget(self.owner_combo)
        layout.addWidget(QLabel("Share with"))
        self.recipient_combo = QComboBox()
        self.recipient_combo.setObjectName("ProtectRecipient")
        self.recipient_combo.currentIndexChanged.connect(self._refresh)
        layout.addWidget(self.recipient_combo)
        self.profile_help = named(QLabel("Profiles will be available after the new key service is connected."), "MutedText")
        self.profile_help.setWordWrap(True)
        layout.addWidget(self.profile_help)
        self.manage_button = named(QPushButton("Manage profiles"), "SecondaryButton")
        self.manage_button.clicked.connect(lambda: self.navigate_requested.emit("keys"))
        layout.addWidget(self.manage_button)
        layout.addStretch()

    def _build_review_step(self) -> None:
        layout = self._panel("Review and protect", "Review the file and authorized profiles before protecting it.")
        self.review_label = named(QLabel(), "MutedText")
        self.review_label.setTextFormat(Qt.TextFormat.PlainText)
        self.review_label.setWordWrap(True)
        layout.addWidget(self.review_label)
        row = QHBoxLayout()
        self.output_input = QLineEdit()
        self.output_input.setObjectName("ProtectOutputInput")
        self.output_input.setPlaceholderText("Choose a protected file destination")
        self.output_input.setReadOnly(True)
        row.addWidget(self.output_input, 1)
        self.output_browse_button = named(QPushButton("Save As..."), "SecondaryButton")
        self.output_browse_button.clicked.connect(self.browse_output)
        row.addWidget(self.output_browse_button)
        layout.addLayout(row)
        self.output_status_label = named(QLabel(), "MutedText")
        self.output_status_label.setWordWrap(True)
        layout.addWidget(self.output_status_label)
        self.availability_note = named(QLabel(
            "This file will be encrypted and signed automatically. Only the selected profiles can recover it."
        ), "MutedText")
        self.availability_note.setWordWrap(True)
        layout.addWidget(self.availability_note)
        self.protect_button = named(QPushButton("Protect File"), "PrimaryButton")
        self.protect_button.setObjectName("ProtectFileAction")
        self.protect_button.setEnabled(False)
        self.protect_button.clicked.connect(self.request_protection)
        layout.addWidget(self.protect_button)
        self.action_status_label = named(QLabel(), "MutedText")
        self.action_status_label.setObjectName("ProtectActionStatus")
        self.action_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.action_status_label.setWordWrap(True)
        layout.addWidget(self.action_status_label)
        # Selecting another destination invalidates the previous success state.
        self.output_input.textChanged.connect(self._clear_completed_output)
        layout.addStretch()

    def _clear_completed_output(self, *_args) -> None:
        self._completed_output = None
        self.action_status_label.clear()

    def _on_data_dir_changed(self, _path: str) -> None:
        self._completed_output = None
        self.set_profiles([])
        self.source_input.clear()
        self.output_input.clear()
        self.action_status_label.clear()
        self.go_to_step(0)

    def _on_owner_changed(self, *_args) -> None:
        self.context.select_profile(self.owner_combo.currentData())
        self._refresh()

    def _on_active_profile_changed(self, profile: str) -> None:
        if profile and self.owner_combo.findData(profile) >= 0:
            self.owner_combo.setCurrentIndex(self.owner_combo.findData(profile))
        self._refresh()

    def set_profiles(self, profiles: list[str], *, recipient_profiles: list[str] | None = None,
                     preserve_selection: bool = False, error_message: str = "") -> None:
        """Receive authenticated, non-secret names from the profile bridge."""
        names = sorted({str(name).strip() for name in profiles if str(name).strip()})
        self._profiles = names
        receivers = sorted({str(name).strip() for name in
                            (recipient_profiles if recipient_profiles is not None else profiles)
                            if str(name).strip()})
        self._recipient_profiles = receivers
        previous_owner = self.owner_combo.currentData() if preserve_selection else ""
        previous_recipient = self.recipient_combo.currentData() if preserve_selection else ""
        for combo in (self.owner_combo, self.recipient_combo):
            combo.blockSignals(True)
            combo.clear()
            combo.addItem("Select a profile", "")
            for name in (names if combo is self.owner_combo else receivers):
                combo.addItem(name, name)
            wanted = (previous_owner or self.context.active_profile) if combo is self.owner_combo else previous_recipient
            target = combo.findData(wanted) if wanted else -1
            combo.setCurrentIndex(target if target >= 0 else 0)
            combo.blockSignals(False)
        self.profile_help.setText(
            error_message if error_message else
            "Select your profile and a different recipient. Signing keys are required only for the owner."
            if names else "Unlock your vault in Security & Recovery to load available profiles."
        )
        self._refresh()

    def set_source(self, path: str) -> None:
        self._completed_output = None
        self.action_status_label.clear()
        if self.source_input.text() != str(path):
            self.output_input.clear()
        self.source_input.setText(str(path))
        self._refresh()

    def browse_source(self) -> None:
        if self._busy:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Choose document to protect")
        if path:
            self.set_source(path)

    def browse_output(self) -> None:
        if self._busy:
            return
        source = Path(self.source_input.text())
        proposal = source.with_name(suggested_protected_name(source)) if source.is_file() else Path("protected-file.json")
        path, _ = QFileDialog.getSaveFileName(
            self, "Save protected file", str(proposal), "SDV protected file (*.json)"
        )
        if path:
            self.output_input.setText(path)
            self.action_status_label.clear()
            self._refresh()

    def go_to_step(self, index: int) -> None:
        if not 0 <= index < self.steps.count():
            raise ValueError("Unknown step")
        self.steps.setCurrentIndex(index)
        self._refresh()

    def previous_step(self) -> None:
        if self._busy:
            return
        if self.steps.currentIndex() > 0:
            self.go_to_step(self.steps.currentIndex() - 1)
        else:
            self.back_requested.emit()

    def next_step(self) -> None:
        if self.next_button.isEnabled() and self.steps.currentIndex() < 2:
            self.go_to_step(self.steps.currentIndex() + 1)

    @property
    def current_step(self) -> int:
        return self.steps.currentIndex()

    def set_busy(self, busy: bool) -> None:
        self._busy = bool(busy)
        self._refresh()

    def set_operation_status(self, message: str) -> None:
        # A completed operation leaves the output file on disk. Remember only
        # this successful destination for feedback; never bypass overwrite checks.
        self._completed_output = (
            Path(self.output_input.text()).resolve()
            if message.startswith('Protected file saved:') and self.output_input.text().strip()
            else None
        )
        self.action_status_label.setText(message)
        self._refresh()

    def request_protection(self) -> None:
        if self._busy or not self.protect_button.isEnabled():
            return
        from desktop.guided_operations import prepare_protect_operation
        try:
            params = prepare_protect_operation(
                self.source_input.text(), self.owner_combo.currentData(),
                self.recipient_combo.currentData(), self.output_input.text(),
                self.context.data_dir,
            )
        except ValueError as exc:
            self.set_operation_status(f"Cannot protect file: {exc}")
            return
        self.protect_requested.emit(params)

    def _refresh(self, *_args) -> None:
        step = self.steps.currentIndex()
        self.progress_label.setText((
            "Step 1 of 3 · Select a file",
            "Step 2 of 3 · Choose recipients",
            "Step 3 of 3 · Review",
        )[step])
        self.previous_button.setVisible(step > 0)
        self.next_button.setVisible(step < 2)
        source_check = check_protect_source(self.source_input.text(), self.context.data_dir)
        valid_source = source_check.ok
        self.file_status_label.setText(source_check.message)
        output_check = check_output_target(
            self.output_input.text(), self.context.data_dir,
            source_path=self.source_input.text(), protected=True,
        )
        completed_here = (
            self._completed_output is not None
            and self._completed_output == Path(self.output_input.text()).resolve()
            and self._completed_output.is_file()
            and output_check.message == "A file already exists at this destination. Choose a different name."
        )
        self.output_status_label.setText("" if completed_here else output_check.message)
        owner = self.owner_combo.currentData()
        recipient = self.recipient_combo.currentData()
        valid_recipients = (owner in self._profiles and recipient in self._recipient_profiles
                            and bool(owner) and bool(recipient) and owner != recipient)
        self.next_button.setEnabled(not self._busy and (valid_source if step == 0 else valid_recipients if step == 1 else False))
        self.previous_button.setEnabled(not self._busy)
        self.cancel_button.setEnabled(not self._busy)
        self.source_browse_button.setEnabled(not self._busy)
        self.output_browse_button.setEnabled(not self._busy)
        self.manage_button.setEnabled(not self._busy)
        self.owner_combo.setEnabled(not self._busy)
        self.recipient_combo.setEnabled(not self._busy)
        self.protect_button.setEnabled(bool(step == 2 and not self._busy and valid_source
                                            and valid_recipients and output_check.ok))
        self.review_label.setText(
            f"File: {Path(self.source_input.text()).name or 'Not selected'}\n"
            f"Owner: {self.owner_combo.currentData() or 'Not selected'}\n"
            f"Recipient: {self.recipient_combo.currentData() or 'Not selected'}"
        )
