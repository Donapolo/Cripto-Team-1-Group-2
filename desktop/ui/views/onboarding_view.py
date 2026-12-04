"""First-run guidance. Never authenticates or stores secrets itself."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QFrame, QLabel, QPushButton, QVBoxLayout, QWidget

from desktop.context import DesktopContext
from desktop.ui.theme import named


class OnboardingView(QWidget):
    """Guide vault creation without exposing algorithm selection or secrets."""

    navigate_requested = Signal(str)

    def __init__(self, context: DesktopContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.context = context
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(15)
        layout.addWidget(named(QLabel("Welcome to Secure Document Vault"), "HeroTitle"))
        description = named(QLabel(
            "Start with a local vault. New profiles automatically receive two "
            "key pairs for secure signing and document access. Your private keys "
            "stay on this computer; passwords are not saved in settings."
        ), "HeroSubtitle")
        description.setWordWrap(True)
        layout.addWidget(description)

        panel = named(QFrame(), "InfoPanel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(20, 20, 20, 20)
        panel_layout.setSpacing(14)
        self.status_label = named(QLabel(), "SectionTitle")
        self.status_note = named(QLabel(), "MutedText")
        self.status_note.setWordWrap(True)
        panel_layout.addWidget(self.status_label)
        panel_layout.addWidget(self.status_note)
        self.primary_button = named(QPushButton(), "PrimaryButton")
        self.primary_button.clicked.connect(lambda: self.navigate_requested.emit("keys"))
        panel_layout.addWidget(self.primary_button)
        choose_folder = named(QPushButton("Choose a different vault folder"), "SecondaryButton")
        choose_folder.clicked.connect(lambda: self.navigate_requested.emit("settings"))
        panel_layout.addWidget(choose_folder)
        layout.addWidget(panel)
        layout.addStretch()
        self.context.data_dir_changed.connect(self.refresh)
        self.refresh()

    def refresh(self, _path: str = "") -> None:
        # Registry presence is not proof of authentication or integrity.
        if self.context.registry_exists:
            self.status_label.setText("Vault files found")
            self.status_note.setText(
                "Open Security & Recovery to unlock your vault. Existing legacy "
                "keys remain available to open older documents. The registry "
                "has not been authenticated on this screen."
            )
            self.primary_button.setText("Open Security & Recovery")
        else:
            self.status_label.setText("Create your first vault")
            self.status_note.setText(
                "No registry was found in the selected folder. Create your "
                "first profile in Security & Recovery. The app will create a "
                "signing key pair and a document-access key pair automatically."
            )
            self.primary_button.setText("Create vault and profile")
