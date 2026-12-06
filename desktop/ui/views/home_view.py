"""User-centered landing page and guided flows; legacy tools remain separate."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QScrollArea,
    QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from desktop.context import DesktopContext
from desktop.ui.theme import COLORS, icon, named
from desktop.ui.views.onboarding_view import OnboardingView
from desktop.ui.views.open_view import OpenView
from desktop.ui.views.protect_view import ProtectView


class HomeView(QWidget):
    navigate_requested = Signal(str)
    stage_changed = Signal(str)

    def __init__(self, context: DesktopContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.context = context
        self._stage_ids = {"home": 0, "onboarding": 1, "protect": 2, "open": 3}
        self.stage_stack = QStackedWidget()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self.stage_stack)

        self.stage_stack.addWidget(self._build_landing())
        self.onboarding_view = OnboardingView(context)
        self.protect_view = ProtectView(context)
        self.open_view = OpenView(context)
        for view in (self.onboarding_view, self.protect_view, self.open_view):
            self.stage_stack.addWidget(view)
            view.navigate_requested.connect(self.navigate_requested.emit)
        self.protect_view.back_requested.connect(lambda: self.show_stage("home"))
        self.open_view.back_requested.connect(lambda: self.show_stage("home"))
        context.data_dir_changed.connect(self.refresh_status)
        self.refresh_status()
        self.show_stage("home" if context.registry_exists else "onboarding")

    def _build_landing(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(22)

        hero = named(QFrame(), "HeroPanel")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(26, 28, 26, 28)
        left = QVBoxLayout()
        left.setSpacing(10)
        eyebrow = QLabel("SECURE DOCUMENT VAULT  /  DESKTOP")
        eyebrow.setStyleSheet("color:#55B1FF; font-weight:700; font-size:11px;")
        title = named(QLabel("Your documents, under your control."), "HeroTitle")
        title.setWordWrap(True)
        subtitle = named(QLabel(
            "Choose what you want to do. The app guides you through each step "
            "and uses your signing and document-access keys automatically."
        ), "HeroSubtitle")
        subtitle.setWordWrap(True)
        subtitle.setMaximumWidth(650)
        left.addWidget(eyebrow)
        left.addWidget(title)
        left.addWidget(subtitle)
        hero_layout.addLayout(left, 1)
        shield = QLabel()
        shield.setPixmap(icon("shield", COLORS["accent"], 76).pixmap(76, 76))
        hero_layout.addWidget(shield, 0, Qt.AlignmentFlag.AlignTop)
        layout.addWidget(hero)

        layout.addWidget(named(QLabel("What would you like to do?"), "SectionTitle"))
        grid = QGridLayout()
        grid.setSpacing(16)
        actions = [
            ("Protect a File", "Select a file and choose who may open it.", "lock", "protect"),
            ("Open a Protected File", "Verify permissions and recover your document.", "unlock", "open"),
            ("Security & Recovery", "Access your vault, profiles and backups.", "key", "keys"),
        ]
        for index, (heading, detail, symbol, destination) in enumerate(actions):
            grid.addWidget(self._card(heading, detail, symbol, destination), index // 2, index % 2)
        layout.addLayout(grid)

        panel = named(QFrame(), "InfoPanel")
        status_layout = QVBoxLayout(panel)
        status_layout.setContentsMargins(20, 18, 20, 18)
        status_layout.setSpacing(7)
        status_layout.addWidget(QLabel("Local vault"))
        self.status_label = named(QLabel(), "MutedText")
        self.status_label.setWordWrap(True)
        self.data_label = named(QLabel(), "MutedText")
        self.data_label.setWordWrap(True)
        self.data_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status_layout.addWidget(self.status_label)
        status_layout.addWidget(self.data_label)
        layout.addWidget(panel)
        layout.addStretch()
        scroll.setWidget(content)
        return scroll

    def _card(self, heading: str, description: str, symbol: str, destination: str) -> QFrame:
        card = named(QFrame(), "ActionCard")
        card.setMinimumHeight(192)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        box = QVBoxLayout(card)
        box.setContentsMargins(20, 20, 20, 18)
        box.setSpacing(11)
        pictogram = QLabel()
        pictogram.setPixmap(icon(symbol, COLORS["accent"], 28).pixmap(28, 28))
        box.addWidget(pictogram)
        name = named(QLabel(heading), "CardTitle")
        name.setWordWrap(True)
        box.addWidget(name)
        desc = named(QLabel(description), "CardDescription")
        desc.setWordWrap(True)
        box.addWidget(desc)
        box.addStretch()
        button = named(QPushButton("Get started"), "PrimaryButton")
        button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        if destination in self._stage_ids:
            button.clicked.connect(lambda _checked=False, stage=destination: self.show_stage(stage))
        else:
            button.clicked.connect(lambda _checked=False, page=destination: self.navigate_requested.emit(page))
        box.addWidget(button)
        return card

    @property
    def current_stage(self) -> str:
        index = self.stage_stack.currentIndex()
        return next(key for key, value in self._stage_ids.items() if value == index)

    def show_stage(self, stage: str) -> None:
        if stage not in self._stage_ids:
            raise ValueError("Unknown Home workflow")
        self.stage_stack.setCurrentIndex(self._stage_ids[stage])
        self.stage_changed.emit(stage)

    def refresh_status(self, _path: str = "") -> None:
        # File presence cannot establish that a registry is authentic/unlocked.
        self.status_label.setText(
            "Vault files found. Open Security & Recovery to authenticate."
            if self.context.registry_exists else
            "No vault registry found. Start with Create Vault to set up a local profile."
        )
        self.data_label.setText(f"Selected folder: {self.context.data_dir}")
        self.onboarding_view.refresh()
