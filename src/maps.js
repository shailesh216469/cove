/**
 * OpenStreetMap + Leaflet Encrypted Location Sharing
 * Coordinates are encrypted end-to-end inside the message payload before leaving the browser.
 * Includes proper OpenStreetMap attribution (`© OpenStreetMap contributors`).
 */

import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

const OSM_TILE_URL = 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';
const OSM_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a> contributors';

function makePinIcon() {
  return L.divIcon({
    className: 'cove-osm-pin-wrap',
    html: `<span class="cove-osm-pin" aria-hidden="true"></span>`,
    iconSize: [24, 24],
    iconAnchor: [12, 22],
  });
}

let pickerMap = null;
let pickerMarker = null;
let selectedCoords = null;

export function destroyLocationPicker() {
  if (pickerMap) {
    pickerMap.remove();
    pickerMap = null;
    pickerMarker = null;
  }
}

export function initLocationPicker({ containerEl, initialLat = 28.6139, initialLng = 77.209, onSelect = () => {} }) {
  destroyLocationPicker();
  selectedCoords = { lat: initialLat, lng: initialLng, label: `${initialLat.toFixed(4)}, ${initialLng.toFixed(4)}` };

  pickerMap = L.map(containerEl, {
    center: [initialLat, initialLng],
    zoom: 12,
    zoomControl: true,
    attributionControl: true,
  });

  L.tileLayer(OSM_TILE_URL, {
    attribution: OSM_ATTRIBUTION,
    maxZoom: 19,
  }).addTo(pickerMap);

  pickerMarker = L.marker([initialLat, initialLng], { icon: makePinIcon(), draggable: true }).addTo(pickerMap);

  const updateSelection = async (lat, lng, shouldReverse = true) => {
    selectedCoords = {
      lat: Number(lat.toFixed(6)),
      lng: Number(lng.toFixed(6)),
      label: `${lat.toFixed(4)}, ${lng.toFixed(4)}`,
    };
    onSelect(selectedCoords);
    if (shouldReverse) {
      const resolved = await reverseGeocode(lat, lng);
      if (resolved && selectedCoords && Math.abs(selectedCoords.lat - lat) < 0.0005) {
        selectedCoords = { ...selectedCoords, label: resolved };
        onSelect(selectedCoords);
      }
    }
  };

  pickerMap.on('click', (evt) => {
    pickerMarker.setLatLng(evt.latlng);
    updateSelection(evt.latlng.lat, evt.latlng.lng);
  });

  pickerMarker.on('dragend', () => {
    const pos = pickerMarker.getLatLng();
    updateSelection(pos.lat, pos.lng);
  });

  // Delay invalidateSize slightly so dialog modal animations finish cleanly
  setTimeout(() => {
    pickerMap?.invalidateSize();
  }, 120);

  return {
    getSelected: () => selectedCoords,
    setPoint: (lat, lng, label, zoom = 14) => {
      if (!pickerMap || !pickerMarker) return;
      pickerMap.setView([lat, lng], zoom);
      pickerMarker.setLatLng([lat, lng]);
      selectedCoords = {
        lat: Number(lat.toFixed(6)),
        lng: Number(lng.toFixed(6)),
        label: label || `${lat.toFixed(4)}, ${lng.toFixed(4)}`,
      };
      onSelect(selectedCoords);
    },
  };
}

export async function searchOsmPlaces(query) {
  const q = String(query || '').trim();
  if (!q) return [];
  const url = `https://nominatim.openstreetmap.org/search?format=jsonv2&limit=5&q=${encodeURIComponent(q)}`;
  const res = await fetch(url, { headers: { Accept: 'application/json' } });
  if (!res.ok) return [];
  const data = await res.json();
  return (data || []).map((item) => ({
    lat: Number(item.lat),
    lng: Number(item.lon),
    label: item.display_name,
  }));
}

export async function reverseGeocode(lat, lng) {
  try {
    const url = `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lng)}`;
    const res = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data?.display_name) return null;
    // Keep concise readable label (first 3 segments)
    return data.display_name.split(',').slice(0, 3).join(',').trim();
  } catch {
    return null;
  }
}

export function getBrowserLocation() {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) {
      return reject(new Error('Geolocation is not supported by this browser.'));
    }
    navigator.geolocation.getCurrentPosition(
      (pos) =>
        resolve({
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
          accuracy: Math.round(pos.coords.accuracy || 0),
        }),
      (err) => reject(new Error(err.message || 'Could not access your current location.')),
      { enableHighAccuracy: true, timeout: 10_000, maximumAge: 30_000 }
    );
  });
}

/**
 * Mounts a crisp interactive inline Leaflet OSM map inside an encrypted location chat bubble.
 */
export function mountInlineLocationMap(containerEl, { lat, lng, label }) {
  const map = L.map(containerEl, {
    center: [lat, lng],
    zoom: 14,
    zoomControl: false,
    scrollWheelZoom: false,
    dragging: false,
    doubleClickZoom: true,
    attributionControl: true,
  });
  L.tileLayer(OSM_TILE_URL, {
    attribution: OSM_ATTRIBUTION,
    maxZoom: 18,
  }).addTo(map);
  const marker = L.marker([lat, lng], { icon: makePinIcon() }).addTo(map);
  if (label) marker.bindTooltip(label);
  setTimeout(() => map.invalidateSize(), 80);
  return map;
}
