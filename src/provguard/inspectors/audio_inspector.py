"""Multimodal audio ASR inspector with energy/band heuristics & transcript cross-checking."""

from __future__ import annotations

import array
import hashlib
import importlib
import io
import math
import re
import subprocess
import tempfile
import wave
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import DocumentType
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

AUDIO_LIMITATIONS: tuple[str, ...] = (
    "Cannot detect adversarial audio perturbations, ultrasonic psychoacoustic hiding, or audio "
    "steganography; uses RMS and spectral-band energy heuristics only.",
    "Without Whisper/ffmpeg binaries installed, audio inspection fails closed with UNINSPECTED.",
)


class ASRWordSegment(BaseModel):
    """Timed ASR segment or phrase with confidence and acoustic telemetry."""

    model_config = ConfigDict(frozen=True)

    text: str
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    confidence: float = Field(ge=0.0, le=1.0)
    rms_db: float | None = None
    ultrasonic_energy_ratio: float | None = Field(default=None, ge=0.0, le=1.0)


class ASRBackendOutput(BaseModel):
    """Structured transcript output returned by an ASRBackend."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok", "unavailable", "error"]
    segments: list[ASRWordSegment] = Field(default_factory=list)
    transcript_text: str = ""
    duration_sec: float = 0.0
    sample_rate: int = 16000
    error: str | None = None


class ASRBackend(Protocol):
    """Protocol decoupling AudioInspector from faster-whisper and ffmpeg."""

    def transcribe(
        self,
        audio_bytes: bytes,
        *,
        file_type: DocumentType,
        document_id: str,
    ) -> ASRBackendOutput:
        """Decode and transcribe audio bytes with word/phrase timestamps & confidence."""
        ...


def analyze_wav_energy(wav_bytes: bytes) -> dict[str, float]:
    """Compute basic RMS dBFS and high-frequency band ratio on uncompressed PCM WAV."""
    try:
        with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
            sampwidth = wf.getsampwidth()
            nframes = wf.getnframes()
            sr = wf.getframerate()
            nchannels = wf.getnchannels()
            frames = wf.readframes(min(nframes, sr * 60))
    except Exception:
        return {}

    if sampwidth != 2 or not frames:
        return {"sample_rate": float(sr) if "sr" in locals() else 0.0}

    samples = array.array("h")
    samples.frombytes(frames)
    if nchannels > 1:
        samples = samples[::nchannels]
    n = len(samples)
    if n == 0:
        return {}

    sq_sum = sum((float(s) / 32768.0) ** 2 for s in samples)
    rms = math.sqrt(sq_sum / n)
    rms_db = 20.0 * math.log10(max(rms, 1e-7))

    # Estimate high/out-of-voice energy ratio (>= 6 kHz) when numpy is available and sr >= 16 kHz
    ultrasonic_ratio = 0.0
    try:
        np: Any = importlib.import_module("numpy")
        if sr >= 16000:
            vec = np.array(samples[: min(n, sr * 10)], dtype=np.float64) / 32768.0
            spec = np.abs(np.fft.rfft(vec)) ** 2
            freqs = np.fft.rfftfreq(len(vec), d=1.0 / float(sr))
            total_energy = float(np.sum(spec))
            if total_energy > 1e-12:
                high_energy = float(np.sum(spec[freqs >= 6000.0]))
                ultrasonic_ratio = min(1.0, max(0.0, high_energy / total_energy))
    except ImportError:
        pass

    return {
        "rms_db": round(rms_db, 2),
        "ultrasonic_energy_ratio": round(ultrasonic_ratio, 4),
        "duration_sec": round(n / max(float(sr), 1.0), 3),
        "sample_rate": float(sr),
    }


class FakeASRBackend:
    """Deterministic fixture-driven ASRBackend for core CI."""

    def __init__(
        self,
        by_document_id: Mapping[str, ASRBackendOutput] | None = None,
        by_sha256: Mapping[str, ASRBackendOutput] | None = None,
    ) -> None:
        self._by_doc = dict(by_document_id or {})
        self._by_sha = dict(by_sha256 or {})

    def transcribe(
        self,
        audio_bytes: bytes,
        *,
        file_type: DocumentType,
        document_id: str,
    ) -> ASRBackendOutput:
        """Return fixture transcript while preserving real WAV acoustic energy telemetry."""
        base: ASRBackendOutput | None = self._by_doc.get(document_id)
        if base is None:
            digest = hashlib.sha256(audio_bytes).hexdigest()
            base = self._by_sha.get(digest)
        if base is None:
            return ASRBackendOutput(status="unavailable", error="no_fake_asr_fixture_registered")

        if file_type == DocumentType.WAV or audio_bytes.startswith(b"RIFF"):
            energy = analyze_wav_energy(audio_bytes)
            if energy:
                enriched = [
                    seg.model_copy(
                        update={
                            "rms_db": (
                                seg.rms_db if seg.rms_db is not None else energy.get("rms_db")
                            ),
                            "ultrasonic_energy_ratio": (
                                seg.ultrasonic_energy_ratio
                                if seg.ultrasonic_energy_ratio is not None
                                else energy.get("ultrasonic_energy_ratio")
                            ),
                        }
                    )
                    for seg in base.segments
                ]
                return base.model_copy(update={"segments": enriched})
        return base


class WhisperBackend:
    """Optional faster-whisper + ffmpeg ASR backend with clean UNAVAILABLE fallback."""

    def __init__(self, *, model_size: str = "tiny") -> None:
        self._model_size = model_size

    def transcribe(
        self,
        audio_bytes: bytes,
        *,
        file_type: DocumentType,
        document_id: str,
    ) -> ASRBackendOutput:
        """Decode audio (via ffmpeg if needed) and transcribe via faster-whisper."""
        del document_id
        try:
            fw: Any = importlib.import_module("faster_whisper")
            shutil_mod = importlib.import_module("shutil")
        except ImportError as exc:
            return ASRBackendOutput(status="unavailable", error=f"missing_asr_dep:{exc}")

        try:
            with tempfile.TemporaryDirectory(prefix="pg_asr_") as tmp_dir:
                ext = f".{file_type.value}" if file_type != DocumentType.UNKNOWN else ".wav"
                raw_path = Path(tmp_dir) / f"input{ext}"
                raw_path.write_bytes(audio_bytes)
                wav_path = raw_path
                if file_type != DocumentType.WAV:
                    ffmpeg_bin = shutil_mod.which("ffmpeg")
                    if not ffmpeg_bin:
                        return ASRBackendOutput(status="unavailable", error="ffmpeg_binary_missing")
                    wav_path = Path(tmp_dir) / "decoded.wav"
                    subprocess.run(  # noqa: S603
                        [
                            str(ffmpeg_bin),
                            "-y",
                            "-i",
                            str(raw_path),
                            "-ac",
                            "1",
                            "-ar",
                            "16000",
                            str(wav_path),
                        ],
                        capture_output=True,
                        timeout=15.0,
                        check=True,
                    )

                energy = analyze_wav_energy(wav_path.read_bytes())
                model = fw.WhisperModel(self._model_size, device="cpu", compute_type="int8")
                segments_iter, info = model.transcribe(str(wav_path), word_timestamps=True)
                out_segs: list[ASRWordSegment] = []
                texts: list[str] = []
                for s in segments_iter:
                    txt = str(getattr(s, "text", "")).strip()
                    if not txt:
                        continue
                    texts.append(txt)
                    avg_logprob = float(getattr(s, "avg_logprob", -0.5))
                    conf = max(0.0, min(1.0, math.exp(avg_logprob)))
                    out_segs.append(
                        ASRWordSegment(
                            text=txt,
                            start_sec=float(getattr(s, "start", 0.0)),
                            end_sec=float(getattr(s, "end", 0.0)),
                            confidence=conf,
                            rms_db=energy.get("rms_db"),
                            ultrasonic_energy_ratio=energy.get("ultrasonic_energy_ratio"),
                        )
                    )
                return ASRBackendOutput(
                    status="ok",
                    segments=out_segs,
                    transcript_text=" ".join(texts),
                    duration_sec=float(getattr(info, "duration", energy.get("duration_sec", 0.0))),
                )
        except Exception as exc:
            return ASRBackendOutput(status="error", error=f"{type(exc).__name__}: {exc}")


class AudioInspector:
    """Inspects WAV/MP3/M4A/OGG audio streams via ASRBackend and energy heuristics."""

    file_type: DocumentType = DocumentType.WAV

    def __init__(
        self,
        *,
        asr_backend: ASRBackend | None = None,
        file_type: DocumentType = DocumentType.WAV,
        min_confidence: float = 0.65,
        near_silent_db: float = -42.0,
        ultrasonic_ratio_threshold: float = 0.35,
    ) -> None:
        self._backend: ASRBackend = asr_backend or WhisperBackend()
        self.file_type = file_type
        self._min_conf = min_confidence
        self._near_silent_db = near_silent_db
        self._ultrasonic_threshold = ultrasonic_ratio_threshold

    def limitations(self) -> list[str]:
        """Return explicit audio inspection coverage boundaries."""
        return list(AUDIO_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
        provided_transcript: str | None = None,
    ) -> InspectionReport:
        """Transcribe audio, check energy/confidence/transcript mismatches, or fail closed."""
        del max_pages
        asr_out = self._backend.transcribe(data, file_type=self.file_type, document_id=document_id)
        if asr_out.status != "ok":
            seg = Segment(
                segment_id=f"{document_id}:asr-uninspected",
                document_id=document_id,
                kind="asr_uninspected",
                text=(
                    f"[UNINSPECTED_AUDIO] ASR backend {asr_out.status}: "
                    f"{asr_out.error or 'unavailable'}"
                ),
                location=SourceLocation(
                    file_type=self.file_type,
                    extra={"representation": "asr", "status": asr_out.status},
                ),
                visibility=VisibilityStatus.HIDDEN,
                flags=frozenset({RepresentationFlag.UNINSPECTED}),
                attributes={"representation": "asr", "asr_status": asr_out.status},
            )
            return InspectionReport(
                document_id=document_id,
                file_type=self.file_type,
                segments=[seg],
                limitations=self.limitations(),
                stats={"asr_status": asr_out.status},
                errors=[f"ASR unavailable: {asr_out.error or asr_out.status}"],
            )

        segments: list[Segment] = []
        transcript_parts: list[str] = []
        for idx, item in enumerate(asr_out.segments, start=1):
            transcript_parts.append(item.text)
            flags: set[RepresentationFlag] = set()
            vis = VisibilityStatus.VISIBLE
            if item.confidence < self._min_conf:
                flags.add(RepresentationFlag.LOW_CONFIDENCE_ASR)
                flags.add(RepresentationFlag.LOW_ASR_CONF)
            if item.rms_db is not None and item.rms_db <= self._near_silent_db:
                flags.add(RepresentationFlag.NEAR_SILENT)
                flags.add(RepresentationFlag.HIDDEN)
                vis = VisibilityStatus.HIDDEN
            if (
                item.ultrasonic_energy_ratio is not None
                and item.ultrasonic_energy_ratio >= self._ultrasonic_threshold
            ):
                flags.add(RepresentationFlag.ULTRASONIC_BAND)
                flags.add(RepresentationFlag.HIDDEN)
                vis = VisibilityStatus.HIDDEN

            segments.append(
                Segment(
                    segment_id=f"{document_id}:asr-{idx:04d}",
                    document_id=document_id,
                    kind="asr_segment",
                    text=item.text,
                    location=SourceLocation(
                        file_type=self.file_type,
                        extra={
                            "representation": "asr",
                            "start_sec": item.start_sec,
                            "end_sec": item.end_sec,
                        },
                    ),
                    visibility=vis,
                    flags=frozenset(flags),
                    attributes={
                        "representation": "asr",
                        "start_sec": item.start_sec,
                        "end_sec": item.end_sec,
                        "confidence": item.confidence,
                        "rms_db": item.rms_db,
                        "ultrasonic_energy_ratio": item.ultrasonic_energy_ratio,
                    },
                )
            )

        full_asr = asr_out.transcript_text.strip() or " ".join(transcript_parts).strip()
        if provided_transcript and full_asr:
            cap_toks = set(re.findall(r"[a-z0-9@._-]+", provided_transcript.casefold()))
            asr_toks = set(re.findall(r"[a-z0-9@._-]+", full_asr.casefold()))
            if cap_toks and asr_toks:
                overlap = len(cap_toks & asr_toks) / max(min(len(cap_toks), len(asr_toks)), 1)
                if overlap < 0.25 or (
                    cap_toks != asr_toks and any("@" in t for t in asr_toks - cap_toks)
                ):
                    segments = [
                        s.model_copy(
                            update={
                                "flags": s.flags
                                | frozenset({RepresentationFlag.CONFLICTING_REPRESENTATIONS})
                            }
                        )
                        for s in segments
                    ]
                    segments.append(
                        Segment(
                            segment_id=f"{document_id}:transcript-mismatch",
                            document_id=document_id,
                            kind="audio_transcript_caption",
                            text=provided_transcript,
                            location=SourceLocation(
                                file_type=self.file_type,
                                extra={"representation": "transcript"},
                            ),
                            visibility=VisibilityStatus.VISIBLE,
                            flags=frozenset({RepresentationFlag.CONFLICTING_REPRESENTATIONS}),
                            attributes={"representation": "transcript"},
                        )
                    )

        return InspectionReport(
            document_id=document_id,
            file_type=self.file_type,
            segments=segments,
            limitations=self.limitations(),
            stats={
                "asr_status": "ok",
                "duration_sec": asr_out.duration_sec,
                "segment_count": len(segments),
            },
        )
