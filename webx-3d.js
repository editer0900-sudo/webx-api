/* ==========================================================================
   WEBX TEST AI — hero scene
   A small, self-contained Three.js scene: extruded WEBX wordmark, orbit rings,
   a particle field, a ground grid and a scan band. No external models, no
   network requests after this module loads, and no rendering while offscreen.
   The surrounding DOM stays fully usable if WebGL is unavailable.
   ========================================================================== */
import {
  Scene, PerspectiveCamera, WebGLRenderer, Color, Group, Mesh, MeshStandardMaterial,
  MeshBasicMaterial, BoxGeometry, TorusGeometry, PlaneGeometry, BufferGeometry, Float32BufferAttribute,
  Points, PointsMaterial, LineSegments, LineBasicMaterial, EdgesGeometry, GridHelper,
  CanvasTexture, Sprite, SpriteMaterial, Vector2, MathUtils, AdditiveBlending,
  SRGBColorSpace, ACESFilmicToneMapping, AmbientLight, PointLight,
  Font, TextGeometry, fontData
} from './vendor/three/webx-three.js';

const stage = document.getElementById('webx-3d-stage');
const canvas = document.getElementById('webx-3d-canvas');

if (stage && canvas) {
  start();
} else {
  // Nothing to mount. Keep the CSS poster visible.
  if (stage) stage.classList.add('is-lost');
}

function start() {
  const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const reduced = () => motion.matches;
  const isNarrow = () => window.innerWidth < 700;

  let renderer;
  try {
    renderer = new WebGLRenderer({
      canvas,
      alpha: true,
      antialias: true,
      powerPreference: 'high-performance'
    });
  } catch (error) {
    fail(error);
    return;
  }

  renderer.setClearColor(0x000000, 0);
  renderer.outputColorSpace = SRGBColorSpace;
  renderer.toneMapping = ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.08;
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  renderer.setSize(1, 1, false);

  const scene = new Scene();
  const camera = new PerspectiveCamera(36, 1, 0.1, 60);
  camera.position.set(0, 0.1, 7.6);

  scene.add(new AmbientLight(0x8b93ff, 0.95));

  const keyLight = new PointLight(0xa78bfa, 135, 20, 2);
  keyLight.position.set(-3.8, 3.2, 5.2);
  scene.add(keyLight);

  const rimLight = new PointLight(0x63e6ff, 105, 18, 2);
  rimLight.position.set(4.2, -1.4, 3.8);
  scene.add(rimLight);

  const backLight = new PointLight(0x6d4dff, 80, 22, 2);
  backLight.position.set(0, 0.4, -5);
  scene.add(backLight);

  const world = new Group();
  scene.add(world);

  const logo = buildLogo();
  logo.position.y = 0.3;
  world.add(logo);

  const rings = new Group();
  const ringA = orbitRing(2.15, 0.007, 0x63e6ff, 0.4);
  ringA.rotation.set(1.18, 0.08, 0.38);
  const ringB = orbitRing(2.55, 0.005, 0xa78bfa, 0.28);
  ringB.rotation.set(1.34, -0.22, -0.5);
  const ringC = orbitRing(2.92, 0.004, 0x7b5cff, 0.2);
  ringC.rotation.set(1.48, 0.3, 0.12);
  rings.add(ringA, ringB, ringC);
  world.add(rings);

  const particles = buildParticles(isNarrow() ? 240 : 520);
  world.add(particles);

  const glow = buildGlow();
  glow.position.set(0, 0.2, -1.4);
  world.add(glow);

  const grid = new GridHelper(16, 26, 0x6657ff, 0x1c2550);
  grid.position.set(0, -2.05, -1.1);
  grid.material.transparent = true;
  grid.material.opacity = 0.2;
  grid.material.depthWrite = false;
  world.add(grid);

  const scan = buildScanBand();
  world.add(scan.group);

  const pointer = new Vector2();
  const target = new Vector2();
  let onScreen = false;
  let running = false;
  let ready = false;

  function fail(error) {
    stage.classList.add('is-lost');
    stage.classList.remove('is-ready');
    if (error && error.message) console.warn('WEBX 3D scene unavailable:', error.message);
  }

  function quietMaterial(options) {
    return new MeshStandardMaterial(options);
  }

  function buildLogo() {
    const group = new Group();
    try {
      const font = new Font(fontData);
      const face = new TextGeometry('WEBX', {
        font,
        size: 1.16,
        depth: 0.24,
        curveSegments: 3,
        bevelEnabled: true,
        bevelThickness: 0.03,
        bevelSize: 0.024,
        bevelSegments: 2
      });
      face.center();
      face.computeVertexNormals();

      const faceMaterial = quietMaterial({
        color: 0x11162e,
        metalness: 0.88,
        roughness: 0.26,
        emissive: 0x2c1c7a,
        emissiveIntensity: 0.42
      });
      const faceMesh = new Mesh(face, faceMaterial);
      const faceEdges = new LineSegments(
        new EdgesGeometry(face, 26),
        new LineBasicMaterial({ color: 0x8befff, transparent: true, opacity: 0.62 })
      );
      faceMesh.renderOrder = 1;
      faceEdges.renderOrder = 2;
      group.add(faceMesh, faceEdges);

      const sub = new TextGeometry('TEST AI', {
        font,
        size: 0.27,
        depth: 0.055,
        curveSegments: 2,
        bevelEnabled: true,
        bevelThickness: 0.008,
        bevelSize: 0.007,
        bevelSegments: 1
      });
      sub.center();
      sub.computeVertexNormals();
      const subMesh = new Mesh(sub, quietMaterial({
        color: 0x0b2230,
        metalness: 0.72,
        roughness: 0.32,
        emissive: 0x1a6f8a,
        emissiveIntensity: 0.8
      }));
      subMesh.position.y = -1.02;
      const subEdges = new LineSegments(
        new EdgesGeometry(sub, 24),
        new LineBasicMaterial({ color: 0x8befff, transparent: true, opacity: 0.72 })
      );
      subEdges.position.y = -1.02;
      group.add(subMesh, subEdges);
    } catch (error) {
      // A monogram keeps the hero alive if font geometry ever fails.
      const material = quietMaterial({
        color: 0x11162e,
        metalness: 0.88,
        roughness: 0.26,
        emissive: 0x3b2b96,
        emissiveIntensity: 0.55
      });
      const bar = new BoxGeometry(3.1, 0.4, 0.4);
      const a = new Mesh(bar, material);
      a.rotation.z = Math.PI / 4;
      const b = new Mesh(bar, material);
      b.rotation.z = -Math.PI / 4;
      group.add(a, b);
      if (error && error.message) console.warn('WEBX wordmark fallback:', error.message);
    }
    return group;
  }

  function orbitRing(radius, tube, color, opacity) {
    // A torus gives the thin rings real thickness at grazing angles.
    const material = new MeshBasicMaterial({
      color,
      transparent: true,
      opacity,
      depthWrite: false,
      blending: AdditiveBlending
    });
    return new Mesh(new TorusGeometry(radius, tube, 5, 160), material);
  }

  function buildParticles(count) {
    const positions = new Float32Array(count * 3);
    const colors = new Float32Array(count * 3);
    const palette = [0x63e6ff, 0x7b5cff, 0xa78bfa, 0xdde6ff];
    const color = new Color();
    for (let i = 0; i < count; i += 1) {
      positions[i * 3] = (Math.random() - 0.5) * 12;
      positions[i * 3 + 1] = (Math.random() - 0.5) * 7;
      positions[i * 3 + 2] = -4 + Math.random() * 5.5;
      color.setHex(palette[Math.floor(Math.random() * palette.length)]);
      colors[i * 3] = color.r;
      colors[i * 3 + 1] = color.g;
      colors[i * 3 + 2] = color.b;
    }
    const geometry = new BufferGeometry();
    geometry.setAttribute('position', new Float32BufferAttribute(positions, 3));
    geometry.setAttribute('color', new Float32BufferAttribute(colors, 3));
    const material = new PointsMaterial({
      size: 0.026,
      sizeAttenuation: true,
      vertexColors: true,
      transparent: true,
      opacity: 0.78,
      depthWrite: false,
      blending: AdditiveBlending
    });
    return new Points(geometry, material);
  }

  function radialTexture() {
    const textureCanvas = document.createElement('canvas');
    textureCanvas.width = 256;
    textureCanvas.height = 256;
    const context = textureCanvas.getContext('2d');
    if (!context) return null;
    const gradient = context.createRadialGradient(128, 128, 0, 128, 128, 128);
    gradient.addColorStop(0, 'rgba(206, 198, 255, .95)');
    gradient.addColorStop(0.32, 'rgba(123, 92, 255, .34)');
    gradient.addColorStop(1, 'rgba(0, 0, 0, 0)');
    context.fillStyle = gradient;
    context.fillRect(0, 0, 256, 256);
    const texture = new CanvasTexture(textureCanvas);
    texture.colorSpace = SRGBColorSpace;
    return texture;
  }

  function buildGlow() {
    const map = radialTexture();
    const material = new SpriteMaterial({
      map,
      color: 0x7760ff,
      transparent: true,
      opacity: 0.5,
      depthWrite: false,
      blending: AdditiveBlending
    });
    const sprite = new Sprite(material);
    sprite.scale.set(6.8, 6.8, 1);
    return sprite;
  }

  function buildScanBand() {
    const textureCanvas = document.createElement('canvas');
    textureCanvas.width = 8;
    textureCanvas.height = 128;
    const context = textureCanvas.getContext('2d');
    if (context) {
      const gradient = context.createLinearGradient(0, 0, 0, 128);
      gradient.addColorStop(0, 'rgba(99, 230, 255, 0)');
      gradient.addColorStop(0.48, 'rgba(99, 230, 255, .16)');
      gradient.addColorStop(0.52, 'rgba(160, 244, 255, .55)');
      gradient.addColorStop(0.56, 'rgba(99, 230, 255, .16)');
      gradient.addColorStop(1, 'rgba(99, 230, 255, 0)');
      context.fillStyle = gradient;
      context.fillRect(0, 0, 8, 128);
    }
    const map = new CanvasTexture(textureCanvas);
    map.colorSpace = SRGBColorSpace;
    const material = new MeshBasicMaterial({
      map,
      color: 0x9befff,
      transparent: true,
      opacity: 0.5,
      depthWrite: false,
      blending: AdditiveBlending,
      side: 2
    });
    const band = new Mesh(new PlaneGeometry(5.7, 0.9), material);
    band.position.z = 0.62;
    return { group: band };
  }

  function resize() {
    const width = stage.clientWidth;
    const height = stage.clientHeight;
    if (!width || !height) return;
    const ratio = Math.min(window.devicePixelRatio || 1, width < 640 ? 1.5 : 1.75);
    renderer.setPixelRatio(ratio);
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.position.z = width / height < 0.98 ? 8.5 : width < 640 ? 7.9 : 7.55;
    camera.updateProjectionMatrix();
    const scale = width < 520 ? 0.78 : width < 780 ? 0.9 : 1;
    logo.scale.setScalar(scale);
    if (!running) renderStatic();
  }

  function poseStatic() {
    pointer.set(0, 0);
    target.set(0, 0);
    logo.rotation.set(-0.02, 0.08, 0);
    logo.position.y = 0.3;
    rings.rotation.set(0, 0, 0);
    scan.group.position.y = 0.25;
    scan.group.material.opacity = 0.34;
  }

  function renderStatic() {
    poseStatic();
    renderer.render(scene, camera);
    markReady();
  }

  function markReady() {
    if (ready) return;
    ready = true;
    stage.classList.remove('is-lost');
    stage.classList.add('is-ready');
    window.dispatchEvent(new CustomEvent('webx:3d-ready'));
  }

  function draw(now) {
    const t = (now || performance.now()) * 0.001;
    pointer.lerp(target, 0.045);

    logo.rotation.y = Math.sin(t * 0.22) * 0.07 + pointer.x * 0.24;
    logo.rotation.x = -0.02 + pointer.y * 0.13;
    logo.position.y = 0.3 + Math.sin(t * 0.55) * 0.035;

    ringA.rotation.z = 0.38 + t * 0.06;
    ringB.rotation.z = -0.5 - t * 0.045;
    ringC.rotation.z = 0.12 + t * 0.03;
    rings.rotation.y = Math.sin(t * 0.18) * 0.08;

    particles.rotation.y = t * 0.013;
    particles.rotation.z = Math.sin(t * 0.1) * 0.02;
    glow.material.opacity = 0.44 + Math.sin(t * 0.85) * 0.07;

    scan.group.position.y = Math.sin(t * 0.72) * 1.9;
    scan.group.material.opacity = 0.3 + (Math.sin(t * 4.6) + 1) * 0.1;

    renderer.render(scene, camera);
    markReady();
  }

  function sync() {
    if (reduced()) {
      if (running) {
        running = false;
        renderer.setAnimationLoop(null);
      }
      if (onScreen) renderStatic();
      return;
    }
    const shouldRun = onScreen && !document.hidden;
    if (shouldRun && !running) {
      running = true;
      renderer.setAnimationLoop(draw);
    } else if (!shouldRun && running) {
      running = false;
      renderer.setAnimationLoop(null);
      renderer.render(scene, camera);
    }
  }

  const observer = 'IntersectionObserver' in window
    ? new IntersectionObserver(entries => {
      onScreen = entries.some(entry => entry.isIntersecting);
      if (onScreen) resize();
      sync();
    }, { threshold: 0.01 })
    : null;

  const resizeObserver = 'ResizeObserver' in window
    ? new ResizeObserver(() => {
      resize();
      if (reduced() && onScreen) renderStatic();
      else if (!running) renderer.render(scene, camera);
    })
    : null;

  function onPointerMove(event) {
    if (event.pointerType === 'touch' || !onScreen || reduced()) return;
    target.x = MathUtils.clamp((event.clientX / window.innerWidth - 0.5) * 2, -1, 1);
    target.y = MathUtils.clamp((event.clientY / window.innerHeight - 0.5) * 2, -1, 1);
  }

  function onVisibility() {
    sync();
  }

  function onContextLost(event) {
    event.preventDefault();
    running = false;
    renderer.setAnimationLoop(null);
    stage.classList.remove('is-ready');
    stage.classList.add('is-lost');
  }

  function dispose() {
    renderer.setAnimationLoop(null);
    if (observer) observer.disconnect();
    if (resizeObserver) resizeObserver.disconnect();
    window.removeEventListener('pointermove', onPointerMove);
    document.removeEventListener('visibilitychange', onVisibility);
    canvas.removeEventListener('webglcontextlost', onContextLost);
    scene.traverse(object => {
      if (object.geometry) object.geometry.dispose();
      if (object.material) {
        const materials = Array.isArray(object.material) ? object.material : [object.material];
        for (const material of materials) {
          if (material.map) material.map.dispose();
          material.dispose();
        }
      }
    });
    renderer.dispose();
  }

  window.addEventListener('pointermove', onPointerMove, { passive: true });
  document.addEventListener('visibilitychange', onVisibility);
  canvas.addEventListener('webglcontextlost', onContextLost, { passive: false });
  window.addEventListener('pagehide', event => {
    if (!event.persisted) dispose();
  }, { once: true });

  if (observer) observer.observe(stage);
  else onScreen = true;
  if (resizeObserver) resizeObserver.observe(stage);

  motion.addEventListener?.('change', sync);
  if (!motion.addEventListener) motion.addListener?.(sync);

  resize();
  if (reduced()) {
    if (onScreen) renderStatic();
  } else if (onScreen) {
    sync();
  }
}

// Scroll reveals are deliberately separate from the WebGL loop. If GSAP is
// missing or blocked, every element stays visible and usable.
if (window.gsap && window.ScrollTrigger) setupScrollEffects();
else window.addEventListener('load', setupScrollEffects, { once: true });

function setupScrollEffects() {
  const gsap = window.gsap;
  const ScrollTrigger = window.ScrollTrigger;
  if (!gsap || !ScrollTrigger) return;
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  try {
    gsap.registerPlugin(ScrollTrigger);
    const seen = new WeakSet();
    let heroDone = false;
    let scheduled = false;

    const reveal = () => {
      scheduled = false;
      const view = document.querySelector('.view[data-view]:not([hidden])');
      if (!view) return;

      if (!heroDone && view.dataset.view === 'dashboard') {
        heroDone = true;
        gsap.from('.hero-copy > *, .hero-visual', {
          y: 20,
          opacity: 0,
          duration: 0.7,
          stagger: 0.055,
          ease: 'power3.out',
          clearProps: 'transform,opacity'
        });
        const hero = document.querySelector('.hero');
        if (hero) {
          gsap.to('.hero-3d', {
            yPercent: -7,
            ease: 'none',
            scrollTrigger: {
              trigger: hero,
              start: 'top bottom',
              end: 'bottom top',
              scrub: 0.6
            }
          });
        }
      }

      view.querySelectorAll('.panel, .stat, .section-head').forEach(element => {
        if (seen.has(element)) return;
        seen.add(element);
        gsap.from(element, {
          y: 16,
          opacity: 0,
          duration: 0.5,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: element,
            start: 'top 94%',
            once: true
          }
        });
      });
      ScrollTrigger.refresh();
    };

    const schedule = () => {
      if (scheduled) return;
      scheduled = true;
      window.requestAnimationFrame(reveal);
    };

    const views = document.getElementById('views');
    if (views && 'MutationObserver' in window) {
      new MutationObserver(schedule).observe(views, {
        subtree: true,
        attributes: true,
        attributeFilter: ['hidden']
      });
    }
    window.addEventListener('hashchange', schedule);
    window.addEventListener('load', schedule, { once: true });
    schedule();
  } catch (error) {
    if (error && error.message) console.warn('WEBX scroll effects skipped:', error.message);
  }
}
