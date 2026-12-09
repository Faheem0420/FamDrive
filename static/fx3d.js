/* FamCloud 3D Sky & Reactive Vault Aura — self-hosted WebGL/Canvas FX, zero external CDNs. */
(function () {
  "use strict";

  const reducedMotion =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function initSkyShader() {
    const canvas = document.getElementById("sky-webgl-canvas");
    if (!canvas || reducedMotion) return;

    const gl =
      canvas.getContext("webgl", { alpha: true, antialias: false, powerPreference: "low-power" }) ||
      canvas.getContext("experimental-webgl");
    if (!gl) return;

    const vsSrc =
      "attribute vec2 aPos;varying vec2 vUv;void main(){vUv=aPos*0.5+0.5;gl_Position=vec4(aPos,0.0,1.0);}";
    const fsSrc = [
      "precision mediump float;",
      "varying vec2 vUv;",
      "uniform float uTime;",
      "uniform vec2 uMouse;",
      "uniform vec2 uRes;",
      "float hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453123);}",
      "float noise(vec2 p){",
      "  vec2 i=floor(p),f=fract(p);",
      "  vec2 u=f*f*(3.0-2.0*f);",
      "  return mix(mix(hash(i),hash(i+vec2(1.0,0.0)),u.x),mix(hash(i+vec2(0.0,1.0)),hash(i+vec2(1.0,1.0)),u.x),u.y);",
      "}",
      "float fbm(vec2 p){",
      "  float v=0.0,a=0.5;",
      "  mat2 r=mat2(0.8,0.6,-0.6,0.8);",
      "  for(int i=0;i<4;i++){v+=a*noise(p);p=r*p*2.02;a*=0.5;}",
      "  return v;",
      "}",
      "void main(){",
      "  vec2 uv=vUv;",
      "  float aspect=uRes.x/max(uRes.y,1.0);",
      "  vec2 baseP=vec2((uv.x-0.5)*aspect,uv.y-0.5)+(uMouse-0.5)*0.08;",
      "  float t1=uTime*0.14;",
      "  vec2 p1=baseP*1.9+vec2(t1,-t1*0.22);",
      "  float q1=fbm(p1);",
      "  float c1=smoothstep(0.38,0.85,fbm(p1*1.35+q1*1.15));",
      "  float t2=uTime*0.24;",
      "  vec2 p2=baseP*2.7+vec2(-t2*0.85,t2*0.18);",
      "  float q2=fbm(p2+vec2(q1*0.6));",
      "  float c2=smoothstep(0.42,0.86,fbm(p2*1.2+q2*1.35));",
      "  float horizonBand=smoothstep(0.94,0.05,uv.y);",
      "  float cloudMix=clamp((c1*0.55+c2*0.72)*horizonBand,0.0,1.0);",
      "  vec3 zenithBlue=vec3(0.133,0.188,0.627);",
      "  vec3 midAzure=vec3(0.357,0.486,0.949);",
      "  vec3 cloudWhite=vec3(0.965,0.976,1.000);",
      "  vec3 sky=mix(zenithBlue,midAzure,smoothstep(0.95,0.14,uv.y));",
      "  sky=mix(sky,cloudWhite,cloudMix*0.88);",
      "  gl_FragColor=vec4(sky,1.0);",
      "}",
    ].join("\n");

    function compile(type, src) {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return sh;
    }

    const prog = gl.createProgram();
    gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
    gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, "aPos");
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

    const uTime = gl.getUniformLocation(prog, "uTime");
    const uMouse = gl.getUniformLocation(prog, "uMouse");
    const uRes = gl.getUniformLocation(prog, "uRes");

    let mx = 0.5;
    let my = 0.5;
    let targetMx = 0.5;
    let targetMy = 0.5;
    window.addEventListener(
      "pointermove",
      (e) => {
        targetMx = e.clientX / Math.max(window.innerWidth, 1);
        targetMy = 1.0 - e.clientY / Math.max(window.innerHeight, 1);
      },
      { passive: true }
    );

    function resize() {
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (w <= 0 || h <= 0) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.floor(w * dpr));
      canvas.height = Math.max(1, Math.floor(h * dpr));
      gl.viewport(0, 0, canvas.width, canvas.height);
    }
    window.addEventListener("resize", resize);
    resize();

    function frame(now) {
      if (!document.hidden && canvas.offsetParent !== null) {
        if (canvas.width <= 1 || canvas.height <= 1) resize();
        mx += (targetMx - mx) * 0.05;
        my += (targetMy - my) * 0.05;
        gl.uniform1f(uTime, now * 0.001);
        gl.uniform2f(uMouse, mx, my);
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      }
      window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);
  }

  function createVaultRing() {
    let rafId = null;
    let energy = 0.2;
    let targetEnergy = 0.2;
    let warning = 0;

    function drawStatic(canvas, ctx) {
      const w = canvas.width;
      const h = canvas.height;
      const cx = w / 2;
      const cy = h / 2;
      ctx.clearRect(0, 0, w, h);
      const spokes = 96;
      for (let i = 0; i < spokes; i++) {
        const ang = (i / spokes) * Math.PI * 2;
        const rIn = 50;
        const rOut = 74;
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(ang) * rIn, cy + Math.sin(ang) * rIn);
        ctx.lineTo(cx + Math.cos(ang) * rOut, cy + Math.sin(ang) * rOut);
        ctx.strokeStyle = i % 3 === 0 ? "rgba(56, 189, 248, 0.55)" : "rgba(226, 232, 240, 0.3)";
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }
    }

    function step() {
      const canvas = document.getElementById("vault-aura-canvas");
      if (!canvas || canvas.offsetParent === null || document.hidden) {
        rafId = null;
        return;
      }
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        rafId = null;
        return;
      }

      const w = canvas.width;
      const h = canvas.height;
      const cx = w / 2;
      const cy = h / 2;
      const t = performance.now() * 0.0018;
      energy += (targetEnergy - energy) * 0.1;
      warning = Math.max(0, warning - 0.03);

      ctx.clearRect(0, 0, w, h);
      const spokes = 96;
      for (let i = 0; i < spokes; i++) {
        const ang = (i / spokes) * Math.PI * 2 + t * 0.12;
        const wave = Math.sin(i * 0.45 + t * 2.1) * 0.5 + 0.5;
        const rIn = 50;
        const rOut = 66 + wave * (12 + energy * 24);
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(ang) * rIn, cy + Math.sin(ang) * rIn);
        ctx.lineTo(cx + Math.cos(ang) * rOut, cy + Math.sin(ang) * rOut);
        if (warning > 0.05) {
          ctx.strokeStyle = "rgba(248, 113, 113, " + (0.4 + wave * 0.5) + ")";
        } else {
          const alpha = 0.18 + wave * 0.35 + energy * 0.3;
          ctx.strokeStyle =
            i % 3 === 0
              ? "rgba(56, 189, 248, " + alpha + ")"
              : "rgba(226, 232, 240, " + alpha * 0.7 + ")";
        }
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }
      rafId = window.requestAnimationFrame(step);
    }

    return {
      start: function () {
        const canvas = document.getElementById("vault-aura-canvas");
        if (!canvas) return;
        const ctx = canvas.getContext("2d");
        if (reducedMotion && ctx) {
          drawStatic(canvas, ctx);
          return;
        }
        if (rafId === null) {
          rafId = window.requestAnimationFrame(step);
        }
      },
      stop: function () {
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
      },
      setEnergy: function (val) {
        targetEnergy = Math.max(0.2, Math.min(1.0, val));
      },
      flashError: function () {
        warning = 1.0;
        this.start();
      },
    };
  }

  window.FamCloudVaultFX = createVaultRing();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSkyShader);
  } else {
    initSkyShader();
  }
})();
