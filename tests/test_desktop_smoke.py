"""Smoke tests for the v2 desktop signature view and SignatureService contract."""

from unittest.mock import MagicMock

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication, QMainWindow, QStackedWidget
from desktop.ui.views.signatures_view import SignaturesView


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture
def mock_context():
    context = MagicMock()
    context.make_service.return_value = MagicMock()
    return context


@pytest.fixture(autouse=True)
def mock_ask_password(monkeypatch):
    # SignaturesView imports ask_password INSIDE verify_signature(), from this module.
    monkeypatch.setattr(
        "desktop.ui.dialogs.password_dialog.ask_password",
        lambda *args, **kwargs: "mocked_password",
    )


@pytest.fixture
def mock_signature_service(monkeypatch):
    # The view now uses the service layer instead of the low-level verifier.
    service = MagicMock()
    monkeypatch.setattr(
        "desktop.ui.views.signatures_view.SignatureService",
        lambda vault_service: service,
    )
    return service


def test_signatures_view_initialization(qapp, mock_context):
    view = SignaturesView(context=mock_context, parent=None)
    assert view is not None
    assert view.btn_verify.isEnabled() is False


def test_signature_valid(qapp, mock_context, mock_signature_service):
    view = SignaturesView(context=mock_context)
    container = {"signer_id": "test123"}
    view.container_data = container
    mock_signature_service.verify_document.return_value = {
        "status": "VALID",
        "signer_id": "test123",
        "message": "The signature is authentic and authorized.",
    }

    view.verify_signature()

    assert "VALID" in view.txt_results.toPlainText()
    assert "test123" in view.txt_results.toPlainText()
    mock_context.make_service.assert_called_once_with("mocked_password")
    mock_signature_service.verify_document.assert_called_once_with(container)


def test_signature_tampered(qapp, mock_context, mock_signature_service):
    view = SignaturesView(context=mock_context)
    view.container_data = {"signer_id": "test123"}
    mock_signature_service.verify_document.return_value = {
        "status": "REJECTED",
        "signer_id": "Unknown",
        "message": "Invalid Signature: Tampered container",
    }

    view.verify_signature()

    result = view.txt_results.toPlainText()
    assert "REJECTED" in result
    assert "Tampered container" in result


def test_signature_revoked(qapp, mock_context, mock_signature_service):
    view = SignaturesView(context=mock_context)
    view.container_data = {"signer_id": "revoked_user"}
    mock_signature_service.verify_document.return_value = {
        "status": "REJECTED",
        "signer_id": "revoked_user",
        "message": "Signer Rejected (D6 Policy): Key is revoked.",
    }

    view.verify_signature()

    result = view.txt_results.toPlainText()
    assert "REJECTED" in result
    assert "Key is revoked." in result


def test_password_cancel_does_not_start_verification(
    qapp, mock_context, mock_signature_service, monkeypatch
):
    monkeypatch.setattr(
        "desktop.ui.dialogs.password_dialog.ask_password",
        lambda *args, **kwargs: None,
    )
    view = SignaturesView(context=mock_context)
    view.container_data = {"signer_id": "test123"}

    view.verify_signature()

    mock_context.make_service.assert_not_called()
    mock_signature_service.verify_document.assert_not_called()


def test_signature_result_escapes_html(qapp, mock_context, mock_signature_service):
    view = SignaturesView(context=mock_context)
    view.container_data = {"signer_id": "test123"}
    mock_signature_service.verify_document.return_value = {
        "status": "REJECTED",
        "signer_id": "<b>untrusted</b>",
        "message": "<script>alert('x')</script>",
    }

    view.verify_signature()

    output = view.txt_results.toPlainText()
    assert "<b>untrusted</b>" in output
    assert "<script>alert('x')</script>" in output


def test_main_window_integration(qapp, mock_context):
    main_window = QMainWindow()
    stack = QStackedWidget()
    sig_view = SignaturesView(context=mock_context, parent=main_window)
    stack.addWidget(sig_view)
    assert stack.count() == 1
    assert isinstance(stack.widget(0), SignaturesView)
