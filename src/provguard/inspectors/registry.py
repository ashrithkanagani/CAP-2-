"""Format inspector registry dispatching by magic-byte DocumentType with fail-closed crypto."""

from __future__ import annotations

from provguard.core.exceptions import UnsupportedFileTypeError
from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import DocumentType
from provguard.ingest.encryption import (
    EncryptionDetector,
    EncryptionKind,
    KeyProvider,
    SandboxedDecryptor,
    SMIMESignatureVerifier,
    create_opaque_report,
)
from provguard.ingest.type_detector import MagicByteFileTypeDetector
from provguard.inspectors.audio_inspector import ASRBackend, AudioInspector
from provguard.inspectors.dynamic_html import DynamicHTMLInspector, DynamicHTMLRenderer
from provguard.inspectors.eml_inspector import EMLInspector
from provguard.inspectors.html_inspector import HTMLInspector
from provguard.inspectors.image_inspector import ImageInspector, OCRBackend
from provguard.inspectors.models import FormatInspectorProtocol, InspectionReport, Segment
from provguard.inspectors.pdf_inspector import PDFInspector
from provguard.inspectors.segmenter import Segmenter
from provguard.inspectors.xlsx_inspector import XLSXInspector
from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import RepresentationFlag
from provguard.provenance.value import Value


class InspectorRegistry:
    """Dispatches raw bytes to format inspectors, handling crypto, dynamic HTML, and media."""

    def __init__(
        self,
        inspectors: dict[DocumentType, FormatInspectorProtocol] | None = None,
        segmenter: Segmenter | None = None,
        *,
        key_provider: KeyProvider | None = None,
        smime_verifier: SMIMESignatureVerifier | None = None,
        audit_log: AuditLogProtocol | None = None,
        dag: ProvenanceDAG | None = None,
        max_decryption_depth: int = 3,
        ocr_backend: OCRBackend | None = None,
        asr_backend: ASRBackend | None = None,
        dynamic_html_renderer: DynamicHTMLRenderer | None = None,
        enable_dynamic_html: bool = False,
        extract_embedded_images: bool = True,
    ) -> None:
        self._ocr_backend = ocr_backend
        self._image_inspector = ImageInspector(ocr_backend=ocr_backend)
        self._extract_embedded_images = extract_embedded_images

        if inspectors is not None:
            self._inspectors = dict(inspectors)
        else:
            html_inspector: FormatInspectorProtocol = (
                DynamicHTMLInspector(
                    renderer=dynamic_html_renderer,
                    audit_log=audit_log,
                    enable_dynamic=True,
                )
                if enable_dynamic_html or dynamic_html_renderer is not None
                else HTMLInspector()
            )
            self._inspectors = {
                DocumentType.PDF: PDFInspector(),
                DocumentType.HTML: html_inspector,
                DocumentType.XLSX: XLSXInspector(),
                DocumentType.EML: EMLInspector(),
                DocumentType.PNG: ImageInspector(
                    ocr_backend=ocr_backend, file_type=DocumentType.PNG
                ),
                DocumentType.JPEG: ImageInspector(
                    ocr_backend=ocr_backend, file_type=DocumentType.JPEG
                ),
                DocumentType.WEBP: ImageInspector(
                    ocr_backend=ocr_backend, file_type=DocumentType.WEBP
                ),
                DocumentType.TIFF: ImageInspector(
                    ocr_backend=ocr_backend, file_type=DocumentType.TIFF
                ),
                DocumentType.GIF: ImageInspector(
                    ocr_backend=ocr_backend, file_type=DocumentType.GIF
                ),
                DocumentType.WAV: AudioInspector(
                    asr_backend=asr_backend, file_type=DocumentType.WAV
                ),
                DocumentType.MP3: AudioInspector(
                    asr_backend=asr_backend, file_type=DocumentType.MP3
                ),
                DocumentType.M4A: AudioInspector(
                    asr_backend=asr_backend, file_type=DocumentType.M4A
                ),
                DocumentType.OGG: AudioInspector(
                    asr_backend=asr_backend, file_type=DocumentType.OGG
                ),
            }
        self._segmenter = segmenter or Segmenter()
        self._key_provider = key_provider
        self._smime_verifier = smime_verifier
        self._audit_log = audit_log
        self._dag = dag
        self._encryption_detector = EncryptionDetector()
        self._type_detector = MagicByteFileTypeDetector()
        self._decryptor: SandboxedDecryptor | None = (
            SandboxedDecryptor(
                key_provider=key_provider,
                audit_log=audit_log,
                max_nesting_depth=max_decryption_depth,
            )
            if key_provider is not None
            else None
        )

    def supported_types(self) -> tuple[DocumentType, ...]:
        """Return tuple of registered DocumentType values."""
        return tuple(self._inspectors.keys())

    def get_inspector(self, file_type: DocumentType) -> FormatInspectorProtocol:
        """Look up inspector by DocumentType or fail closed."""
        inspector = self._inspectors.get(file_type)
        if inspector is None:
            raise UnsupportedFileTypeError(
                f"No format inspector registered for file_type={file_type.value!r}"
            )
        return inspector

    def inspect_bytes(
        self,
        data: bytes,
        *,
        document_id: str,
        file_type: DocumentType,
        max_pages: int = 100,
        _depth: int = 0,
    ) -> InspectionReport:
        """Inspect bytes with fail-closed encryption, S/MIME, embedded images, and segmentation."""
        det = self._encryption_detector.detect(data, file_type=file_type)
        if det.encrypted:
            if self._decryptor is None:
                return create_opaque_report(
                    document_id=document_id,
                    file_type=file_type,
                    kind=det.kind,
                    reason=det.reason,
                )
            outcome = self._decryptor.decrypt(
                data,
                document_id=document_id,
                file_type=file_type,
                depth=_depth,
            )
            if not outcome.success or outcome.decrypted_bytes is None:
                opaque = create_opaque_report(
                    document_id=document_id,
                    file_type=file_type,
                    kind=det.kind,
                    reason=outcome.reason,
                )
                opaque.stats["rate_limited"] = outcome.rate_limited
                opaque.stats["decryption_failed"] = True
                return opaque

            if self._dag is not None:
                parent_val = Value.untrusted(
                    f"encrypted:{document_id}",
                    source_ids=[f"{document_id}:opaque"],
                    representation_flags=(RepresentationFlag.ENCRYPTED_OPAQUE,),
                    operation="encrypted_container",
                )
                self._dag.record(parent_val)
                child_val = Value(
                    data=f"decrypted:{outcome.child_document_id}",
                    label=Value.untrusted(
                        f"decrypted:{outcome.child_document_id}",
                        source_ids=[f"{document_id}:opaque", outcome.child_document_id],
                    ).label,
                    parent_ids=(parent_val.value_id,),
                    operation=f"decrypted_from:{document_id}",
                )
                self._dag.record(child_val)

            detected_child = self._type_detector.detect(outcome.decrypted_bytes).file_type
            next_type = detected_child if detected_child != DocumentType.UNKNOWN else file_type
            child_report = self.inspect_bytes(
                outcome.decrypted_bytes,
                document_id=outcome.child_document_id,
                file_type=next_type,
                max_pages=max_pages,
                _depth=outcome.depth,
            )
            child_report.stats["decrypted_from"] = document_id
            child_report.stats["decryption_depth"] = max(
                int(child_report.stats.get("decryption_depth", 0)),
                outcome.depth,
            )
            return child_report

        inspector = self.get_inspector(file_type)
        raw_report = inspector.inspect(data, document_id=document_id, max_pages=max_pages)

        if det.kind == EncryptionKind.SMIME_SIGNED and self._smime_verifier is not None:
            smime_res = self._smime_verifier.verify_eml(data, document_id=document_id)
            raw_report.stats["smime_verification"] = smime_res.model_dump()
            updated_segments: list[Segment] = []
            for seg in raw_report.segments:
                attrs = dict(seg.attributes)
                flags = set(seg.flags)
                if smime_res.valid and smime_res.authenticated_sender:
                    attrs["authenticated_sender"] = smime_res.authenticated_sender
                elif not smime_res.valid:
                    flags.add(RepresentationFlag.SIGNATURE_INVALID)
                updated_segments.append(
                    seg.model_copy(
                        update={
                            "flags": frozenset(flags),
                            "attributes": attrs,
                        }
                    )
                )
            raw_report = InspectionReport(
                document_id=raw_report.document_id,
                file_type=raw_report.file_type,
                segments=updated_segments,
                limitations=raw_report.limitations,
                stats=raw_report.stats,
                errors=raw_report.errors,
            )

        if self._extract_embedded_images:
            raw_report = self._segmenter.extract_and_inspect_embedded_images(
                data,
                report=raw_report,
                image_inspector=self._image_inspector,
            )

        return self._segmenter.segment_report(raw_report)
