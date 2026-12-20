import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { UnifiedRiskReport } from "../types";

interface ScrollTape3DProps {
  scrollProgress: number; // 0.0 -> 1.0
  report?: UnifiedRiskReport | null;
}

function drawReceiptTexture(report?: UnifiedRiskReport | null): HTMLCanvasElement {
  const canvas = document.createElement("canvas");
  canvas.width = 1024;
  canvas.height = 2048;
  const ctx = canvas.getContext("2d");
  if (!ctx) return canvas;

  ctx.fillStyle = "#FDFCF8";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.strokeStyle = "#E6E2D8";
  ctx.lineWidth = 4;
  ctx.strokeRect(18, 18, canvas.width - 36, canvas.height - 36);

  ctx.fillStyle = "#E5E0D5";
  for (let x = 28; x < canvas.width - 28; x += 36) {
    ctx.beginPath();
    ctx.arc(x, 22, 6, 0, Math.PI * 2);
    ctx.fill();
  }

  const ink = "#14171A";
  const muted = "#646B73";
  const accent =
    report?.risk_tier === "Low Risk"
      ? "#059669"
      : report?.risk_tier === "Suspicious"
      ? "#D97706"
      : "#DC2626";

  let y = 105;
  const padX = 76;
  const maxW = canvas.width - padX * 2;

  const drawDivider = (dashed = true) => {
    ctx.save();
    ctx.strokeStyle = "#C9C3B8";
    ctx.lineWidth = 2.5;
    if (dashed) ctx.setLineDash([12, 10]);
    ctx.beginPath();
    ctx.moveTo(padX, y);
    ctx.lineTo(canvas.width - padX, y);
    ctx.stroke();
    ctx.restore();
    y += 42;
  };

  const drawRow = (label: string, val: string, valColor = ink) => {
    ctx.fillStyle = muted;
    ctx.font = "600 25px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "left";
    ctx.fillText(label, padX, y);

    ctx.fillStyle = valColor;
    ctx.font = "700 26px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "right";
    const truncated = val.length > 26 ? `${val.slice(0, 24)}..` : val;
    ctx.fillText(truncated, canvas.width - padX, y);
    ctx.textAlign = "left";
    y += 46;
  };

  const drawBlock = (title: string, lines: string[], badgeText?: string) => {
    ctx.fillStyle = accent;
    ctx.font = "700 24px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText(title, padX, y);

    if (badgeText) {
      ctx.textAlign = "right";
      ctx.fillText(badgeText, canvas.width - padX, y);
      ctx.textAlign = "left";
    }
    y += 40;

    ctx.fillStyle = ink;
    ctx.font = "500 25px ui-monospace, SFMono-Regular, Menlo, monospace";
    for (const line of lines) {
      ctx.fillText(line.slice(0, 46), padX, y);
      y += 38;
    }
    y += 18;
    drawDivider();
  };

  ctx.fillStyle = ink;
  ctx.font = "800 44px Georgia, serif";
  ctx.fillText("SCAMGUARD AI", padX, y);
  y += 44;

  ctx.fillStyle = muted;
  ctx.font = "600 23px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.fillText("FORENSIC THREAT AUDIT TAPE // v2.0", padX, y);
  y += 38;
  drawDivider(false);

  const scanId = report ? report.scan_id.slice(0, 8).toUpperCase() : "94A2-DEMO";
  const mode = report ? report.input_type.toUpperCase() : "VOICE + URL";
  const score = report ? report.overall_score : 92;
  const tier = report ? report.risk_tier.toUpperCase() : "HIGH RISK";
  const category = report ? report.scam_category : "KYC / Bank Impersonation";

  drawRow("AUDIT ID", `#${scanId}`);
  drawRow("MODALITY", mode);
  drawRow("CATEGORY", category);
  drawDivider();

  const stage1Lines = report?.audio_metadata
    ? [
        `ASR: ${report.audio_metadata.language.toUpperCase()} (${report.audio_metadata.duration_seconds}s)`,
        `TXT: ${report.audio_metadata.normalized_transcript.slice(0, 40)}`,
        `ENTITIES: ${report.extracted_entities.phone_numbers.length} PHN | ${report.extracted_entities.payment_handles.length} PAY`,
      ]
    : report
    ? [
        `TXT: ${(report.analyzed_text || "Standalone URL Check").slice(0, 40)}`,
        `PHONES: ${report.extracted_entities.phone_numbers[0] || "None"}`,
        `HANDLES: ${report.extracted_entities.payment_handles[0] || "None"}`,
      ]
    : [
        "SPOKEN: 'h t t p s s b i hyphen verify'",
        "NORM  : https://sbi-verify.top/login",
        "PHONE : +919876543210  |  UPI: ravi@oksbi",
      ];
  drawBlock("01 // EXTRACTION & NORMALIZATION", stage1Lines, "PARSED");

  const firstUrl = report?.url_results?.[0];
  const stage2Lines = firstUrl
    ? [
        `ORIG : ${firstUrl.original_url.slice(0, 38)}`,
        `FINAL: ${firstUrl.final_url.slice(0, 38)}`,
        `AGE  : ${firstUrl.domain_age_days !== null ? `${firstUrl.domain_age_days} DAYS` : "PRIVATE"}  |  SPOOF: ${firstUrl.typosquat_target || "NONE"}`,
      ]
    : report
    ? ["NO EXTERNAL LINKS DETECTED", "SSRF GUARD: ACTIVE (0 BLOCKED)", "CACHE: 15-MIN TTL READY"]
    : [
        "HOP 1: http://bit.ly/3xyz [302]",
        "FINAL: https://sbi-kyc-update.top/login",
        "WHOIS: 4 DAYS OLD  |  SPOOF: sbi.co.in",
      ];
  drawBlock(
    "02 // URL & LINK INTELLIGENCE",
    stage2Lines,
    firstUrl ? `${firstUrl.verdict.toUpperCase()} (${firstUrl.risk_score})` : "CLEAN"
  );

  const tactics = report?.nlp_assessment?.tactics_detected?.slice(0, 2).join(", ") || "urgency, authority";
  const topFlag = report?.red_flags?.[0] || "2-hour KYC suspension threat detected";
  const stage3Lines = [
    `NLP SCORE: ${report?.score_breakdown?.nlp_risk_score ?? 94} / 100`,
    `TACTICS  : ${tactics.slice(0, 34)}`,
    `SIGNAL   : ${topFlag.slice(0, 36)}`,
  ];
  drawBlock("03 // SEMANTIC & SOCIAL REASONING", stage3Lines, "AUDITED");

  ctx.save();
  ctx.strokeStyle = accent;
  ctx.lineWidth = 6;
  ctx.fillStyle = report?.risk_tier === "Low Risk" ? "#ECFDF5" : report?.risk_tier === "Suspicious" ? "#FFFBEB" : "#FEF2F2";
  ctx.fillRect(padX, y, maxW, 175);
  ctx.strokeRect(padX, y, maxW, 175);

  ctx.fillStyle = accent;
  ctx.font = "800 30px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.fillText("FINAL CALIBRATED VERDICT", padX + 34, y + 58);

  ctx.font = "800 58px Georgia, serif";
  ctx.fillText(`${tier}  [${score}/100]`, padX + 34, y + 134);
  ctx.restore();
  y += 225;

  ctx.fillStyle = ink;
  let bx = padX;
  const pattern = [4, 2, 7, 3, 2, 6, 3, 8, 2, 4, 5, 2, 3, 7, 2, 5, 4, 2, 6, 3, 8, 2, 4, 3, 6, 2, 5, 4, 2, 7, 3, 5];
  let idx = 0;
  while (bx < canvas.width - padX - 10) {
    const w = pattern[idx % pattern.length] * 3.5;
    if (idx % 2 === 0) {
      ctx.fillRect(bx, y, w, 78);
    }
    bx += w + 4;
    idx += 1;
  }
  y += 108;
  ctx.fillStyle = muted;
  ctx.font = "600 20px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.textAlign = "center";
  ctx.fillText(`VERIFY HASH // SG-${scanId}-VERIFIED`, canvas.width / 2, y);

  return canvas;
}

export const ScrollTape3D: React.FC<ScrollTape3DProps> = ({ scrollProgress, report }) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const progressRef = useRef(scrollProgress);
  const textureRef = useRef<THREE.CanvasTexture | null>(null);
  const materialRef = useRef<THREE.MeshStandardMaterial | null>(null);
  const [webglUnsupported, setWebglUnsupported] = useState(false);

  progressRef.current = scrollProgress;

  useEffect(() => {
    if (!textureRef.current || !materialRef.current) return;
    const updatedCanvas = drawReceiptTexture(report);
    const newTex = new THREE.CanvasTexture(updatedCanvas);
    newTex.wrapS = THREE.ClampToEdgeWrapping;
    newTex.wrapT = THREE.RepeatWrapping;
    newTex.colorSpace = THREE.SRGBColorSpace;
    newTex.repeat.set(1, 0.56);

    textureRef.current.dispose();
    textureRef.current = newTex;
    materialRef.current.map = newTex;
    materialRef.current.needsUpdate = true;
  }, [report]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      setWebglUnsupported(true);
      return;
    }

    const width = container.clientWidth || 520;
    const height = container.clientHeight || 540;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(36, width / height, 0.1, 100);
    camera.position.set(0, 0.1, 6.2);

    const ambient = new THREE.AmbientLight(0xffffff, 1.45);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xfffaf0, 1.35);
    keyLight.position.set(3.5, 4.5, 5.0);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0xdbeafe, 0.65);
    rimLight.position.set(-4.0, -2.5, 3.0);
    scene.add(rimLight);

    const canvasTex = drawReceiptTexture(report);
    const texture = new THREE.CanvasTexture(canvasTex);
    texture.wrapS = THREE.ClampToEdgeWrapping;
    texture.wrapT = THREE.RepeatWrapping;
    texture.colorSpace = THREE.SRGBColorSpace;
    texture.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
    texture.repeat.set(1, 0.56);
    textureRef.current = texture;

    const segX = 24;
    const segY = 72;
    const geometry = new THREE.PlaneGeometry(2.35, 4.35, segX, segY);
    const basePositions = new Float32Array(geometry.attributes.position.array);

    const material = new THREE.MeshStandardMaterial({
      map: texture,
      roughness: 0.78,
      metalness: 0.04,
      side: THREE.DoubleSide,
    });
    materialRef.current = material;

    const tapeMesh = new THREE.Mesh(geometry, material);
    scene.add(tapeMesh);

    const pointer = { x: 0, y: 0, targetX: 0, targetY: 0 };
    const onPointerMove = (e: PointerEvent) => {
      const rect = container.getBoundingClientRect();
      pointer.targetX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      pointer.targetY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    };
    container.addEventListener("pointermove", onPointerMove);

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth || 520;
      const h = container.clientHeight || 540;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener("resize", onResize);

    let rafId = 0;
    const clock = new THREE.Clock();

    const animate = () => {
      rafId = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      const p = Math.max(0, Math.min(1, progressRef.current));

      pointer.x += (pointer.targetX - pointer.x) * 0.06;
      pointer.y += (pointer.targetY - pointer.y) * 0.06;

      if (textureRef.current) {
        textureRef.current.offset.y = 0.44 - p * 0.44;
      }

      const posAttr = geometry.attributes.position;
      for (let i = 0; i < posAttr.count; i++) {
        const bx = basePositions[i * 3];
        const by = basePositions[i * 3 + 1];

        const ny = by / 2.175;
        const phase = ny * 2.1 + p * Math.PI * 1.45 + t * 0.45;
        const waveZ = Math.sin(phase) * 0.24 + Math.cos(ny * 1.4 - p * 2.0) * 0.14;
        const curlBottom = ny < -0.55 ? Math.pow((-0.55 - ny) * 1.8, 2) * 0.35 : 0;
        const twistX = Math.sin(ny * 1.3 + p * 2.6) * 0.12 * (bx / 1.175);

        posAttr.setXYZ(i, bx + Math.sin(phase) * 0.05, by, waveZ + curlBottom + twistX);
      }
      posAttr.needsUpdate = true;
      geometry.computeVertexNormals();

      tapeMesh.rotation.y = -0.22 + p * 0.46 + pointer.x * 0.18;
      tapeMesh.rotation.x = 0.08 - p * 0.16 + pointer.y * 0.10;
      tapeMesh.rotation.z = Math.sin(p * Math.PI) * -0.06;

      renderer.render(scene, camera);
    };

    animate();

    return () => {
      cancelAnimationFrame(rafId);
      container.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("resize", onResize);
      geometry.dispose();
      material.dispose();
      if (textureRef.current) textureRef.current.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  if (webglUnsupported) {
    return (
      <div className="flex h-full min-h-[420px] items-center justify-center rounded-3xl border border-stone-300 bg-[#FDFCF8] p-6 shadow-md">
        <div className="w-full max-w-xs space-y-3 font-mono text-xs text-stone-800">
          <div className="border-b border-dashed border-stone-300 pb-2 text-sm font-bold">
            SCAMGUARD AI // AUDIT TAPE
          </div>
          <div>01 EXTRACTION: Spoken URL &amp; E.164 Phone</div>
          <div>02 LINK TRACE: Redirects &amp; WHOIS Age</div>
          <div>03 SEMANTIC NLP: Tactics &amp; Highlights</div>
          <div className="border border-red-300 bg-red-50 p-2 font-bold text-red-700">
            VERDICT: {report ? `${report.risk_tier} [${report.overall_score}/100]` : "HIGH RISK [92/100]"}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      ref={mountRef}
      className="relative h-[440px] w-full cursor-grab active:cursor-grabbing lg:h-[540px]"
      aria-label="Interactive 3D scroll-driven forensic threat tape"
    />
  );
};

