import { useEffect, useRef, useState } from 'react'
import * as THREE from 'three'
import { OrbitControls } from 'three/addons/controls/OrbitControls.js'
import worldOutlines from '../../assets/geo/world-outlines.json'
import styles from './threat-globe.module.scss'

export interface GlobePoint {
  id: string
  lat: number
  lon: number
  severity: string
  country: string | null
  city: string | null
  sourceIp: string
  score: number
  path: string
  synthetic: boolean
}

const countryNames = new Intl.DisplayNames(
  ['en'], { type: 'region' }
)

function locationName(point: GlobePoint) {
  let country = point.country ?? ''

  if (/^[A-Z]{2}$/.test(country)) {
    country = countryNames.of(country) ?? country
  }

  return [point.city, country]
    .filter(Boolean)
    .join(', ') || 'Unknown location'
}

function locationKey(point: GlobePoint) {
  return `${point.lat}:${point.lon}`
}

function groupLocations(points: GlobePoint[]) {
  const groups = new Map<string, GlobePoint[]>()

  for (const point of points.slice(0, 200)) {
    const key = locationKey(point)
    const group = groups.get(key) ?? []
    group.push(point)
    groups.set(key, group)
  }

  const priority: Record<string, number> = {
    HIGH: 3, MEDIUM: 2, LOW: 1,
  }

  return Array.from(groups.values()).map((group) =>
    group.sort((a, b) =>
      (priority[b.severity] ?? 0) -
      (priority[a.severity] ?? 0)
    )
  )
}

interface Props {
  points?: GlobePoint[]
  totalEvents?: number
  mappedEvents?: number
  loading?: boolean
  queryError?: boolean
}

const EMPTY_POINTS: GlobePoint[] = []

export function ThreatGlobe({
  points = EMPTY_POINTS,
  totalEvents,
  mappedEvents,
  loading = false,
  queryError = false,
}: Props) {
  const hostRef = useRef<HTMLDivElement>(null)
  const controlsRef = useRef<OrbitControls | null>(null)
  const rotatingRef = useRef(true)
  const updateMarkersRef = useRef<
    ((points: GlobePoint[]) => void) | null
  >(null)
  const [rotating, setRotating] = useState(true)
  const [failed, setFailed] = useState(false)
  const [selected, setSelected] =
    useState<GlobePoint | null>(null)


  useEffect(() => {
    const host = hostRef.current
    if (!host) return

    let renderer: THREE.WebGLRenderer

    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
      })
    } catch {
      setFailed(true)
      return
    }

    setFailed(false)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(
      42, 1, 0.1, 100
    )

    camera.position.set(0, 0.6, 6.5)

    renderer.setPixelRatio(
      Math.min(window.devicePixelRatio, 1.5)
    )
    renderer.setClearColor(0x000000, 0)
    host.appendChild(renderer.domElement)

    const controls = new OrbitControls(
      camera, renderer.domElement
    )

    controls.enableDamping = true
    controls.enablePan = false
    controls.minDistance = 3.5
    controls.maxDistance = 10
    controls.autoRotate = rotatingRef.current
    controls.autoRotateSpeed = 0.7
    controlsRef.current = controls

    const globe = new THREE.Group()
    scene.add(globe)

    const sphere = new THREE.Mesh(
      new THREE.SphereGeometry(1.6, 48, 32),
      new THREE.MeshPhongMaterial({
        color: 0x15101a,
        emissive: 0x210812,
        shininess: 35,
      })
    )

    globe.add(sphere)

    const gridMaterial = new THREE.LineBasicMaterial({
      color: 0xe11d48,
      transparent: true,
      opacity: 0.35,
    })

    function addLine(vertices: THREE.Vector3[]) {
      const geometry =
        new THREE.BufferGeometry().setFromPoints(vertices)

      globe.add(new THREE.Line(geometry, gridMaterial))
    }

    const radius = 1.61

    for (let lat = -75; lat <= 75; lat += 15) {
      const vertices: THREE.Vector3[] = []
      const phi = THREE.MathUtils.degToRad(lat)

      for (let lon = 0; lon <= 360; lon += 3) {
        const theta = THREE.MathUtils.degToRad(lon)

        vertices.push(new THREE.Vector3(
          radius * Math.cos(phi) * Math.cos(theta),
          radius * Math.sin(phi),
          radius * Math.cos(phi) * -Math.sin(theta)
        ))
      }

      addLine(vertices)
    }

    for (let lon = 0; lon < 360; lon += 15) {
      const vertices: THREE.Vector3[] = []
      const theta = THREE.MathUtils.degToRad(lon)

      for (let lat = -90; lat <= 90; lat += 3) {
        const phi = THREE.MathUtils.degToRad(lat)

        vertices.push(new THREE.Vector3(
          radius * Math.cos(phi) * Math.cos(theta),
          radius * Math.sin(phi),
          radius * Math.cos(phi) * -Math.sin(theta)
        ))
      }

      addLine(vertices)
    }

    // Natural Earth geographic land boundaries.
    const coastlineRadius = 1.625
    const coastlineVertices: number[] = []

    function geographicPosition(lat: number, lon: number) {
      const phi = THREE.MathUtils.degToRad(lat)
      const theta = THREE.MathUtils.degToRad(lon)

      return new THREE.Vector3(
        coastlineRadius * Math.cos(phi) * Math.cos(theta),
        coastlineRadius * Math.sin(phi),
        coastlineRadius * Math.cos(phi) * -Math.sin(theta)
      )
    }

    for (const ring of worldOutlines) {
      for (let i = 1; i < ring.length; i++) {
        const [lonA, latA] = ring[i - 1]
        const [lonB, latB] = ring[i]

        const a = geographicPosition(latA, lonA)
        const b = geographicPosition(latB, lonB)

        // Subdivide long segments to follow the sphere.
        const angle = a.angleTo(b)
        const steps = Math.max(
          1, Math.ceil(angle / THREE.MathUtils.degToRad(2))
        )

        let previous = a

        for (let step = 1; step <= steps; step++) {
          const current = a.clone()
            .lerp(b, step / steps)
            .normalize()
            .multiplyScalar(coastlineRadius)

          coastlineVertices.push(
            previous.x, previous.y, previous.z,
            current.x, current.y, current.z
          )

          previous = current
        }
      }
    }

    const coastlineGeometry = new THREE.BufferGeometry()

    coastlineGeometry.setAttribute(
      'position',
      new THREE.Float32BufferAttribute(coastlineVertices, 3)
    )

    const coastlineMaterial = new THREE.LineBasicMaterial({
      color: 0xfb7185,
      transparent: true,
      opacity: 0.9,
    })

    globe.add(
      new THREE.LineSegments(
        coastlineGeometry,
        coastlineMaterial
      )
    )

    const atmosphere = new THREE.Mesh(
      new THREE.SphereGeometry(1.67, 32, 24),
      new THREE.MeshBasicMaterial({
        color: 0xe11d48,
        transparent: true,
        opacity: 0.055,
        side: THREE.BackSide,
        depthWrite: false,
      })
    )

    globe.add(atmosphere)

    const markerGeometry =
      new THREE.SphereGeometry(0.035, 8, 8)

    const markerMaterials = {
      HIGH: new THREE.MeshBasicMaterial({
        color: 0xff334f,
      }),
      MEDIUM: new THREE.MeshBasicMaterial({
        color: 0xf59e0b,
      }),
      LOW: new THREE.MeshBasicMaterial({
        color: 0x22c55e,
      }),
    }

    const haloGeometry =
      new THREE.SphereGeometry(0.065, 12, 12)

    const reducedMotion = window.matchMedia(
      '(prefers-reduced-motion: reduce)'
    ).matches

    const halos: THREE.Mesh<
      THREE.SphereGeometry,
      THREE.MeshBasicMaterial
    >[] = []

    const labels: {
      element: HTMLButtonElement
      marker: THREE.Mesh
    }[] = []

    const labelLayer = document.createElement('div')
    labelLayer.className = styles.labelLayer
    host.appendChild(labelLayer)

    function updateMarkers(nextPoints: GlobePoint[]) {
      for (const { element, marker } of labels) {
        globe.remove(marker)
        element.remove()
      }

      labels.length = 0

      for (const halo of halos) {
        globe.remove(halo)
        halo.material.dispose()
      }

      halos.length = 0

      for (const group of groupLocations(nextPoints)) {
      const point = group[0]
      if (
        !Number.isFinite(point.lat) ||
        !Number.isFinite(point.lon) ||
        Math.abs(point.lat) > 90 ||
        Math.abs(point.lon) > 180
      ) continue

      const phi = THREE.MathUtils.degToRad(point.lat)
      const theta = THREE.MathUtils.degToRad(point.lon)
      const r = 1.65

      const material =
        point.severity.toUpperCase() === 'HIGH'
          ? markerMaterials.HIGH
          : point.severity.toUpperCase() === 'MEDIUM'
            ? markerMaterials.MEDIUM
            : markerMaterials.LOW

      const marker = new THREE.Mesh(
        markerGeometry, material
      )

      marker.position.set(
        r * Math.cos(phi) * Math.cos(theta),
        r * Math.sin(phi),
        r * Math.cos(phi) * -Math.sin(theta)
      )

      marker.scale.setScalar(
        Math.min(1 + Math.log2(group.length) * 0.3, 2.5)
      )

      globe.add(marker)

      const halo = new THREE.Mesh(
        haloGeometry,
        new THREE.MeshBasicMaterial({
          color: material.color,
          transparent: true,
          opacity: 0.3,
          depthWrite: false,
        })
      )

      halo.position.copy(marker.position)
      globe.add(halo)
      halos.push(halo)

      const label = document.createElement('button')
      label.type = 'button'
      label.className = styles.locationLabel
      label.dataset.severity = point.severity.toUpperCase()
      label.textContent =
        `${locationName(point)} · ${group.length}`
      label.title = [
        locationName(point),
        point.sourceIp,
        point.severity + ' severity',
        'Score: ' + point.score.toFixed(2),
        point.synthetic ? 'Synthetic test event' : '',
      ].filter(Boolean).join(' | ')

      label.setAttribute('aria-label', label.title)

      label.addEventListener('click', () => {
        setSelected(point)
        setRotating(false)
        rotatingRef.current = false
        controls.autoRotate = false
      })

      labelLayer.appendChild(label)
      labels.push({ element: label, marker })
      }
    }

    updateMarkersRef.current = updateMarkers

    scene.add(new THREE.AmbientLight(0xffffff, 1.3))

    const light = new THREE.DirectionalLight(
      0xff718c, 2
    )
    light.position.set(4, 3, 5)
    scene.add(light)

    function resize() {
      if (!host) return

      const width = Math.max(host.clientWidth, 1)
      const height = Math.max(host.clientHeight, 1)

      renderer.setSize(width, height)
      camera.aspect = width / height
      camera.updateProjectionMatrix()
    }

    const observer = new ResizeObserver(resize)
    observer.observe(host)
    resize()

    let frame = 0
    let previous = 0

    function animate(time: number) {
      frame = requestAnimationFrame(animate)

      if (document.hidden || time - previous < 33) {
        return
      }

      previous = time
      controls.update()

      if (!reducedMotion) {
        for (let i = 0; i < halos.length; i++) {
          const phase = (time / 1800 + i * 0.17) % 1
          const halo = halos[i]

          halo.scale.setScalar(1 + phase * 1.8)
          halo.material.opacity = 0.4 * (1 - phase)
        }
      }

      renderer.render(scene, camera)

      const occupied: {
        x: number
        y: number
        width: number
        height: number
      }[] = []

      if (!host) return

      const width = host.clientWidth
      const height = host.clientHeight

      for (const { element, marker } of labels) {
        const position = marker.position
        const facing = camera.position.clone()
          .sub(position)
          .dot(position)

        if (facing <= 0) {
          element.style.visibility = 'hidden'
          continue
        }

        const projected = position.clone().project(camera)
        const x = (projected.x + 1) * width / 2 + 9
        const y = (1 - projected.y) * height / 2 - 10

        const rect = {
          x,
          y,
          width: element.offsetWidth,
          height: element.offsetHeight,
        }

        const overlaps = occupied.some((other) =>
          rect.x < other.x + other.width + 4 &&
          rect.x + rect.width + 4 > other.x &&
          rect.y < other.y + other.height + 4 &&
          rect.y + rect.height + 4 > other.y
        )

        if (
          overlaps ||
          x < 0 ||
          y < 0 ||
          x + rect.width > width ||
          y + rect.height > height
        ) {
          element.style.visibility = 'hidden'
          continue
        }

        occupied.push(rect)
        element.style.visibility = 'visible'
        element.style.transform =
          `translate(${x}px, ${y}px)`
      }

    }

    frame = requestAnimationFrame(animate)

    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      controls.dispose()
      controlsRef.current = null
      updateMarkersRef.current = null

      const geometries = new Set<THREE.BufferGeometry>()
      const materials = new Set<THREE.Material>()

      scene.traverse((object) => {
        if (
          object instanceof THREE.Mesh ||
          object instanceof THREE.Line
        ) {
          geometries.add(object.geometry)

          const list = Array.isArray(object.material)
            ? object.material
            : [object.material]

          list.forEach((material) => materials.add(material))
        }
      })

      geometries.add(markerGeometry)
      geometries.add(haloGeometry)
      Object.values(markerMaterials).forEach(
        (material) => materials.add(material)
      )

      geometries.forEach((geometry) => geometry.dispose())
      materials.forEach((material) => material.dispose())

      renderer.dispose()
      renderer.domElement.remove()
      labelLayer.remove()
    }
  }, [])

  useEffect(() => {
    updateMarkersRef.current?.(points)
  }, [points])

  const locationGroups = groupLocations(points)

  const selectedGroup = selected
    ? locationGroups.find((group) =>
        locationKey(group[0]) === locationKey(selected)
      ) ?? []
    : []

  function selectLocation(point: GlobePoint) {
    setSelected(point)
    setRotating(false)
    rotatingRef.current = false

    const controls = controlsRef.current
    if (!controls) return

    controls.autoRotate = false

    const phi = THREE.MathUtils.degToRad(point.lat)
    const theta = THREE.MathUtils.degToRad(point.lon)
    const distance = controls.object.position.distanceTo(
      controls.target
    )

    controls.object.position.set(
      distance * Math.cos(phi) * Math.cos(theta),
      distance * Math.sin(phi),
      distance * Math.cos(phi) * -Math.sin(theta)
    )

    controls.update()
  }

  function toggleRotation() {
    const next = !rotating
    setRotating(next)
    rotatingRef.current = next

    if (controlsRef.current) {
      controlsRef.current.autoRotate = next
    }
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <span className={styles.eyebrow}>
            GEOSPATIAL INTELLIGENCE
          </span>
          <h2>Global Threat Monitor</h2>
        </div>

        <button
          type="button"
          onClick={toggleRotation}
          disabled={failed}
        >
          {rotating ? 'Pause rotation' : 'Resume rotation'}
        </button>
      </div>

      <div className={styles.geoCoverage}>
        <div className={styles.geoMetrics}>
          <div>
            <small>Mapped events</small>
            <strong>{mappedEvents ?? '—'}</strong>
          </div>
          <div>
            <small>Unmapped events</small>
            <strong>
              {totalEvents !== undefined &&
              mappedEvents !== undefined
                ? Math.max(0, totalEvents - mappedEvents)
                : '—'}
            </strong>
          </div>
          <div>
            <small>Visible locations</small>
            <strong>{locationGroups.length}</strong>
          </div>
        </div>
        <small>
          Latest 100 mapped events across stored history.
          Locations are approximate GeoIP estimates.
        </small>
        {queryError ? (
          <small role="alert">
            Unable to refresh geographical data.
          </small>
        ) : loading ? (
          <small>Loading geographical intelligence...</small>
        ) : points.length === 0 ? (
          <small>No geographically mapped events available.</small>
        ) : null}
      </div>

      <div className={styles.viewport}>
        <div ref={hostRef} className={styles.canvas} />

        {failed && (
          <div className={styles.fallback}>
            WebGL is unavailable on this device.
          </div>
        )}

        <div className={styles.coordinates}>
          AEGIS / GLOBAL MONITOR
        </div>
      </div>

      {locationGroups.length > 0 && (
        <div className={styles.locationDirectory}>
          <span className={styles.eyebrow}>
            MAPPED THREAT LOCATIONS
          </span>

          <div className={styles.locationButtons}>
            {locationGroups.map((group) => (
              <button
                type="button"
                key={locationKey(group[0])}
                data-severity={group[0].severity}
                onClick={() => selectLocation(group[0])}
              >
                {locationName(group[0])}
                <strong>{group.length}</strong>
              </button>
            ))}
          </div>
        </div>
      )}

      {selected && (
        <div className={styles.locationDetail}>
          <div className={styles.detailHeader}>
            <div>
              <span className={styles.eyebrow}>
                THREAT LOCATION
              </span>
              <h3>{locationName(selected)}</h3>
              <small>
                {selectedGroup.length} mapped threat events
                {!selected.city && ' · City unavailable'}
              </small>
            </div>
            <button
              type="button"
              onClick={() => setSelected(null)}
              aria-label="Close threat details"
            >
              Close
            </button>
          </div>

          {selectedGroup.length > 1 && (
            <div className={styles.locationButtons}>
              {selectedGroup.map((event, index) => (
                <button
                  type="button"
                  key={event.id}
                  data-severity={event.severity}
                  onClick={() => setSelected(event)}
                >
                  Event {index + 1}: {event.sourceIp}
                </button>
              ))}
            </div>
          )}

          {selected.synthetic && (
            <div className={styles.syntheticNotice}>
              SYNTHETIC TEST EVENT
            </div>
          )}

          <div className={styles.detailGrid}>
            <div>
              <small>Source IP</small>
              <strong>{selected.sourceIp}</strong>
            </div>
            <div>
              <small>Severity</small>
              <strong data-severity={selected.severity}>
                {selected.severity}
              </strong>
            </div>
            <div>
              <small>Threat score</small>
              <strong>
                {(selected.score * 100).toFixed(1)} / 100
              </strong>
            </div>
            <div>
              <small>Approximate coordinates</small>
              <strong>
                {selected.lat.toFixed(4)},
                {' '}{selected.lon.toFixed(4)}
              </strong>
            </div>
            <div>
              <small>Requested path</small>
              <strong>{selected.path}</strong>
            </div>
          </div>
        </div>
      )}

      <div className={styles.footer}>
        <span>Drag to rotate · Scroll to zoom</span>
        <span>
          {points.length
            ? `${Math.min(points.length, 200)} mapped events / ${locationGroups.length} locations`
            : queryError ? 'Geographical data unavailable' : loading ? 'Loading mapped events' : 'No mapped events available'}
        </span>
      </div>
    </section>
  )
}
