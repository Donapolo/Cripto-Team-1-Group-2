import json
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QPushButton, QLabel, 
    QFileDialog, QTextEdit, QMessageBox
)
from src.services.signature_service import SignatureService

class SignaturesView(QWidget):
    def __init__(self, context, parent=None):
        super().__init__(parent)
        self.context = context
        self.container_data = None
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        
        title = QLabel("Document Signature Verification")
        title.setStyleSheet("font-size: 18px; font-weight: bold; margin-bottom: 10px;")
        layout.addWidget(title)

        info = QLabel("Load a protected document to verify its authenticity and signer status.")
        info.setWordWrap(True)
        layout.addWidget(info)

        self.btn_load = QPushButton("1. Load Protected Document (.json)")
        self.btn_load.clicked.connect(self.load_container)
        layout.addWidget(self.btn_load)

        self.lbl_file_status = QLabel("No document loaded.")
        layout.addWidget(self.lbl_file_status)

        self.btn_verify = QPushButton("2. Verify Signature & Status")
        self.btn_verify.setEnabled(False)
        self.btn_verify.clicked.connect(self.verify_signature)
        layout.addWidget(self.btn_verify)

        layout.addWidget(QLabel("Verification Results:"))
        self.txt_results = QTextEdit()
        self.txt_results.setReadOnly(True)
        layout.addWidget(self.txt_results)

    def load_container(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Open Container", "", "JSON Files (*.json)")
        if not file_path:
            return
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                self.container_data = json.load(f)
            self.lbl_file_status.setText(f"Loaded: {file_path.split('/')[-1]}")
            self.btn_verify.setEnabled(True)
            self.txt_results.clear()
            self.txt_results.append("Document loaded. Ready to verify.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to load file:\n{str(e)}")
            self.container_data = None
            self.btn_verify.setEnabled(False)

    def verify_signature(self):
        if not self.container_data:
            return

        try:
            # We use the password dialog to unlock the vault if needed
            from desktop.ui.dialogs.password_dialog import ask_password
            password = ask_password(self, title="Registry Password", message="Enter the Vault password to verify:")
            if password is None:
                return
                
            vault_service = self.context.make_service(password)
            signature_service = SignatureService(vault_service)
            
            # Call the service
            result = signature_service.verify_document(self.container_data)
            
            # Display result based on status
            color = "green" if result["status"] == "VALID" else ("red" if result["status"] == "REJECTED" else "orange")
            icon = "✅" if result["status"] == "VALID" else ("❌" if result["status"] == "REJECTED" else "⚠")
            
            html = f"""
                <h3 style='color: {color};'>{icon} {result['status']}</h3>
                <p><b>Signer ID:</b> {result['signer_id']}</p>
                <p><b>Details:</b> {result['message']}</p>
            """
            self.txt_results.setHtml(html)

        except Exception as e:
            self.txt_results.setHtml(f"<h3 style='color: red;'>Error</h3><p>{str(e)}</p>")