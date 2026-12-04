"""Guided file opening. VaultService verifies signature/D6 before decryption."""

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QStackedWidget, QVBoxLayout, QWidget,
)

from desktop.context import DesktopContext
from desktop.file_selection import check_open_source, check_output_target
from desktop.ui.theme import named


class OpenView(QWidget):
    back_requested = Signal()
    navigate_requested = Signal(str)
    open_requested = Signal(dict)

    def __init__(self, context: DesktopContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.context = context
        self._busy = False
        self._completed_output: Path | None = None
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 24, 26, 24)
        root.setSpacing(14)
        root.addWidget(named(QLabel("Open a Protected File"), "HeroTitle"))
        intro = named(QLabel("Choose a protected file. Its signature and permissions will be verified automatically."), "MutedText")
        intro.setWordWrap(True)
        root.addWidget(intro)
        self.progress_label = named(QLabel(), "SectionTitle")
        root.addWidget(self.progress_label)
        self.steps = QStackedWidget()
        root.addWidget(self.steps, 1)
        self._build_file_step()
        self._build_access_step()
        self._build_review_step()
        controls = QHBoxLayout()
        self.back_home_button = named(QPushButton("Back to Home"), "SecondaryButton")
        self.back_home_button.clicked.connect(lambda _checked=False: self.back_requested.emit())
        controls.addWidget(self.back_home_button)
        controls.addStretch()
        self.previous_button = named(QPushButton("Previous"), "SecondaryButton")
        self.previous_button.clicked.connect(self.previous_step)
        controls.addWidget(self.previous_button)
        self.next_button = named(QPushButton("Next"), "PrimaryButton")
        self.next_button.clicked.connect(self.next_step)
        controls.addWidget(self.next_button)
        root.addLayout(controls)
        self.context.data_dir_changed.connect(self._on_data_dir_changed)
        self.context.active_profile_changed.connect(self._on_active_profile_changed)
        self._source_check_cache = None
        self.set_profiles([])
        self._refresh()

    def _panel(self, title: str, guidance: str) -> QVBoxLayout:
        panel = named(QFrame(), "InfoPanel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)
        layout.addWidget(named(QLabel(title), "SectionTitle"))
        note = named(QLabel(guidance), "MutedText")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.steps.addWidget(panel)
        return layout

    def _build_file_step(self) -> None:
        layout = self._panel("Choose a protected file", "Select a Secure Document Vault container on your computer.")
        row = QHBoxLayout()
        self.source_input = QLineEdit()
        self.source_input.setObjectName("OpenSourceInput")
        self.source_input.setReadOnly(True)
        self.source_input.setPlaceholderText("No protected file selected")
        row.addWidget(self.source_input, 1)
        self.source_browse_button = named(QPushButton("Browse..."), "SecondaryButton")
        self.source_browse_button.clicked.connect(self.browse_source)
        row.addWidget(self.source_browse_button)
        layout.addLayout(row)
        self.file_status_label = named(QLabel(), "MutedText")
        self.file_status_label.setWordWrap(True)
        layout.addWidget(self.file_status_label)
        layout.addStretch()

    def _build_access_step(self) -> None:
        layout = self._panel(
            "Choose your profile", "The system will check that this profile is allowed to open the container."
        )
        self.profile_combo = QComboBox()
        self.profile_combo.setObjectName("OpenProfile")
        self.profile_combo.currentIndexChanged.connect(self._on_profile_changed)
        layout.addWidget(self.profile_combo)
        self.profile_help = named(QLabel(), "MutedText")
        self.profile_help.setWordWrap(True)
        layout.addWidget(self.profile_help)
        self.manage_button = named(QPushButton("Manage profiles"), "SecondaryButton")
        self.manage_button.clicked.connect(lambda: self.navigate_requested.emit("keys"))
        layout.addWidget(self.manage_button)
        layout.addStretch()

    def _build_review_step(self) -> None:
        layout = self._panel("Verify and recover", "The original container will not be modified.")
        self.review_label = named(QLabel(), "MutedText")
        self.review_label.setTextFormat(Qt.TextFormat.PlainText)
        self.review_label.setWordWrap(True)
        layout.addWidget(self.review_label)
        row = QHBoxLayout()
        self.output_input = QLineEdit()
        self.output_input.setObjectName("OpenOutputInput")
        self.output_input.setPlaceholderText("Choose where to save the recovered file")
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
            "The signature and your access will be checked before restoring any file."
        ), "MutedText")
        self.availability_note.setWordWrap(True)
        layout.addWidget(self.availability_note)
        self.open_button = named(QPushButton("Verify and Open File"), "PrimaryButton")
        self.open_button.setObjectName("OpenFileAction")
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self.request_open)
        layout.addWidget(self.open_button)
        self.action_status_label = named(QLabel(), "MutedText")
        self.action_status_label.setObjectName("OpenActionStatus")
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
        self._source_check_cache = None
        self.set_profiles([])
        self.source_input.clear()
        self.output_input.clear()
        self.action_status_label.clear()
        self.go_to_step(0)

    def _on_profile_changed(self, *_args) -> None:
        self.context.select_profile(self.profile_combo.currentData())
        self._refresh()

    def _on_active_profile_changed(self, profile: str) -> None:
        if profile and self.profile_combo.findData(profile) >= 0:
            self.profile_combo.setCurrentIndex(self.profile_combo.findData(profile))
        self._refresh()

    def set_profiles(self, profiles: list[str], *, preserve_selection: bool = False,
                     error_message: str = "") -> None:
        names = sorted({str(name).strip() for name in profiles if str(name).strip()})
        previous = self.profile_combo.currentData() if preserve_selection else ""
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        self.profile_combo.addItem("Select your profile", "")
        for name in names:
            self.profile_combo.addItem(name, name)
        preferred = previous or self.context.active_profile
        target = self.profile_combo.findData(preferred) if preferred else -1
        self.profile_combo.setCurrentIndex(target if target >= 0 else 0)
        self.profile_combo.blockSignals(False)
        self.profile_help.setText(
            error_message if error_message else
            "Select your profile. The app detects whether this file uses current or legacy keys and verifies your access."
            if names else "Unlock your vault in Security & Recovery to load profiles."
        )
        self._refresh()

    def set_source(self, path: str) -> None:
        self._completed_output = None
        self.action_status_label.clear()
        if self.source_input.text() != str(path):
            self.output_input.clear()
        self._source_check_cache = None
        self.source_input.setText(str(path))
        self._refresh()

    def _checked_source(self):
        """Avoid reparsing potentially large JSON on each combo-box change."""
        path = self.source_input.text()
        try:
            source = Path(path)
            stat = source.stat() if source.is_file() else None
            key = (path, str(self.context.data_dir), stat.st_mtime_ns, stat.st_size) if stat else (path, str(self.context.data_dir))
        except OSError:
            key = (path, str(self.context.data_dir))
        if self._source_check_cache is None or self._source_check_cache[0] != key:
            self._source_check_cache = (key, check_open_source(path, self.context.data_dir))
        return self._source_check_cache[1]

    def browse_source(self) -> None:
        if self._busy:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Choose protected file", "", "SDV containers (*.sdv.json *.json);;All files (*)")
        if path:
            self.set_source(path)

    def browse_output(self) -> None:
        if self._busy:
            return
        source = Path(self.source_input.text())
        # Do not trust the filename claimed by unverified JSON metadata.
        # Metadata is unverified here: a sanitized basename is only a proposal.
        # VaultService verifies the signature BEFORE writing to the chosen path.
        source_check = self._checked_source()
        claimed = Path(source_check.claimed_filename).name if source_check.ok else ""
        if not claimed or claimed in {".", ".."} or any(ord(c) < 32 for c in claimed):
            claimed = "recovered-file"
        proposal = source.with_name(claimed) if source.is_file() else Path("recovered-file")
        path, _ = QFileDialog.getSaveFileName(self, "Save recovered file", str(proposal))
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
            if message.startswith('Verified and recovered file saved:') and self.output_input.text().strip()
            else None
        )
        self.action_status_label.setText(message)
        self._refresh()

    def request_open(self) -> None:
        if self._busy or not self.open_button.isEnabled():
            return
        from desktop.guided_operations import prepare_open_operation
        try:
            params = prepare_open_operation(
                self.source_input.text(), self.profile_combo.currentData(),
                self.output_input.text(), self.context.data_dir,
            )
        except ValueError as exc:
            self.set_operation_status(f"Cannot open file: {exc}")
            return
        self.open_requested.emit(params)

    def _refresh(self, *_args) -> None:
        step = self.steps.currentIndex()
        self.progress_label.setText(("Step 1 of 3 · Choose file", "Step 2 of 3 · Select profile", "Step 3 of 3 · Review")[step])
        self.previous_button.setVisible(step > 0)
        self.next_button.setVisible(step < 2)
        source_check = self._checked_source()
        valid_source = source_check.ok
        self.file_status_label.setText(source_check.message)
        output_check = check_output_target(
            self.output_input.text(), self.context.data_dir,
            source_path=self.source_input.text(), protected=False,
        )
        completed_here = (
            self._completed_output is not None
            and self._completed_output == Path(self.output_input.text()).resolve()
            and self._completed_output.is_file()
            and output_check.message == "A file already exists at this destination. Choose a different name."
        )
        self.output_status_label.setText("" if completed_here else output_check.message)
        valid_profile = bool(self.profile_combo.currentData())
        self.next_button.setEnabled(not self._busy and (valid_source if step == 0 else valid_profile if step == 1 else False))
        self.previous_button.setEnabled(not self._busy)
        self.back_home_button.setEnabled(not self._busy)
        self.source_browse_button.setEnabled(not self._busy)
        self.output_browse_button.setEnabled(not self._busy)
        self.manage_button.setEnabled(not self._busy)
        self.profile_combo.setEnabled(not self._busy)
        self.open_button.setEnabled(bool(step == 2 and not self._busy and valid_source
                                         and valid_profile and output_check.ok))
        self.review_label.setText(
            f"Protected file: {Path(self.source_input.text()).name or 'Not selected'}\n"
            f"Profile: {self.profile_combo.currentData() or 'Not selected'}" +
            (f"\nClaimed original name (not verified): {source_check.claimed_filename}"
             if valid_source and source_check.claimed_filename else "")
        )
