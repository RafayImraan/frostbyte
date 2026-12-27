"use client";

import { useEffect, useRef } from "react";

interface Ripple {
  x: number;
  y: number;
  r: number;
  alpha: number;
}

/**
 * Architectural dot-matrix canvas that responds to cursor movement with
 * subtle displacement and expanding vermilion signal rings. Pure 2D canvas,
 * respects prefers-reduced-motion, zero cheap neon particles.
 */
export function SignalFieldCanvas({ className = "" }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    let width = 0;
    let height = 0;
    let pointerX = -9999;
    let pointerY = -9999;
    let active = false;
    const ripples: Ripple[] = [];
    let lastAutoPulse = 0;

    function resize() {
      if (!canvas || !ctx) return;
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = rect.width;
      height = rect.height;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function onMove(event: PointerEvent) {
      if (!canvas) return;
      const rect = canvas.getBoundingClientRect();
      pointerX = event.clientX - rect.left;
      pointerY = event.clientY - rect.top;
      active =
        pointerX >= 0 &&
        pointerX <= rect.width &&
        pointerY >= 0 &&
        pointerY <= rect.height;
    }

    function onDown(event: PointerEvent) {
      if (!canvas || reduced) return;
      const rect = canvas.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      if (x >= 0 && x <= rect.width && y >= 0 && y <= rect.height) {
        ripples.push({ x, y, r: 8, alpha: 0.75 });
      }
    }

    function onLeave() {
      active = false;
      pointerX = -9999;
      pointerY = -9999;
    }

    resize();
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", onMove, { passive: true });
    window.addEventListener("pointerdown", onDown, { passive: true });
    document.addEventListener("mouseleave", onLeave);

    const spacing = 42;

    function draw(now: number) {
      if (!ctx) return;
      ctx.clearRect(0, 0, width, height);

      // Gentle ambient radar pulse emanating from the right-center focal point
      if (!reduced && now - lastAutoPulse > 3400) {
        lastAutoPulse = now;
        ripples.push({
          x: width * 0.72,
          y: height * 0.48,
          r: 10,
          alpha: 0.34,
        });
      }

      // Advance ripples
      for (let i = ripples.length - 1; i >= 0; i--) {
        const rip = ripples[i];
        rip.r += 3.2;
        rip.alpha *= 0.978;
        if (rip.alpha < 0.015 || rip.r > Math.max(width, height) * 0.8) {
          ripples.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(rip.x, rip.y, rip.r, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(255, 59, 31, ${rip.alpha.toFixed(3)})`;
        ctx.lineWidth = 1.25;
        ctx.stroke();
      }

      const cols = Math.ceil(width / spacing) + 1;
      const rows = Math.ceil(height / spacing) + 1;

      for (let row = 0; row < rows; row++) {
        for (let col = 0; col < cols; col++) {
          const baseX = col * spacing;
          const baseY = row * spacing;

          const dx = baseX - pointerX;
          const dy = baseY - pointerY;
          const dist = Math.hypot(dx, dy);

          let x = baseX;
          let y = baseY;
          let radius = 1.15;
          let heat = 0;

          if (active && dist < 170) {
            const influence = 1 - dist / 170;
            const push = influence * influence * 14;
            const angle = Math.atan2(dy, dx);
            x += Math.cos(angle) * push;
            y += Math.sin(angle) * push;
            radius = 1.15 + influence * 2.1;
            heat = influence;
          }

          // Subtle wave reaction from ripples
          for (let i = 0; i < ripples.length; i++) {
            const rip = ripples[i];
            const rd = Math.abs(Math.hypot(baseX - rip.x, baseY - rip.y) - rip.r);
            if (rd < 24) {
              const w = (1 - rd / 24) * rip.alpha;
              heat = Math.max(heat, w * 1.4);
              radius = Math.max(radius, 1.15 + w * 2.4);
            }
          }

          // Fade smoothly toward edges
          const edgeX = Math.min(baseX / 120, (width - baseX) / 120, 1);
          const edgeY = Math.min(baseY / 100, (height - baseY) / 100, 1);
          const mask = Math.max(0.15, Math.min(edgeX, edgeY));

          ctx.beginPath();
          ctx.arc(x, y, radius, 0, Math.PI * 2);
          if (heat > 0.14) {
            ctx.fillStyle = `rgba(255, 59, 31, ${(Math.min(1, heat * 0.95) * mask).toFixed(3)})`;
          } else {
            ctx.fillStyle = `rgba(244, 241, 234, ${(0.17 * mask).toFixed(3)})`;
          }
          ctx.fill();
        }
      }

      if (!reduced) {
        raf = window.requestAnimationFrame(draw);
      }
    }

    draw(performance.now());

    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerdown", onDown);
      document.removeEventListener("mouseleave", onLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={`pointer-events-none block h-full w-full ${className}`}
    />
  );
}
