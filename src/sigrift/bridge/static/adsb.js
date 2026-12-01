// ADS-B tab logic
(function() {
    const table = document.querySelector('#aircraft-table tbody');
    if (!table) return;

    function getAuthHeaders() {
        var headers = {};
        var token = sessionStorage.getItem('bridge_session_token');
        var apiKey = sessionStorage.getItem('bridge_api_key') || sessionStorage.getItem('bridge_admin_key');
        if (token) headers['X-Session-Token'] = token;
        else if (apiKey) headers['X-API-Key'] = apiKey;
        return headers;
    }

    // Defer Leaflet map creation until tab is first visible
    var map = null;
    // Keyed by ICAO address: no prototype, so no address names a built-in.
    var markers = Object.create(null);
    var trails = Object.create(null);
    var mapInitialized = false;

    function initMap() {
        if (mapInitialized) return;
        var mapEl = document.getElementById('adsb-map');
        if (!mapEl || typeof L === 'undefined') return;
        mapInitialized = true;
        mapEl.innerHTML = '';
        mapEl.style.display = 'block';
        map = L.map('adsb-map').setView([39.8283, -98.5795], 4);
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '&copy; OpenStreetMap',
            maxZoom: 18
        }).addTo(map);
        // Force resize after creation
        setTimeout(function() { if (map) map.invalidateSize(); }, 100);
        setTimeout(function() { if (map) map.invalidateSize(); }, 300);
    }

    // A finite number, or null. Rows stored before the bridge checked
    // positions can hold text where a number belongs ("51.5N").
    function num(v) {
        return Number.isFinite(v) ? v : null;
    }

    function altitudeColor(alt) {
        if (!alt) return '#888';
        if (alt < 5000) return '#2ecc71';
        if (alt < 15000) return '#f1c40f';
        if (alt < 30000) return '#e67e22';
        return '#e74c3c';
    }

    function showAircraft(a, seen) {
        var lat = num(a.lat), lon = num(a.lon), alt = num(a.altitude_ft);
        var speed = num(a.velocity_kts), rssi = num(a.rssi_dbm);
        seen[a.icao_address] = true;
        var tr = document.createElement('tr');
        // Aircraft text is heard over the air: escaped (esc() from dashboard.js).
        tr.innerHTML = '<td>' + esc(a.icao_address || '') + '</td>' +
            '<td>' + esc(a.callsign || '') + '</td>' +
            '<td><span class="badge">' + esc(a.source || '') + '</span></td>' +
            '<td>' + (alt ? Math.round(alt) + ' ft' : '') + '</td>' +
            '<td>' + (speed ? Math.round(speed) + ' kts' : '') + '</td>' +
            '<td>' + (lat && lon ? lat.toFixed(4) + ', ' + lon.toFixed(4) : '') + '</td>' +
            '<td>' + (rssi ? rssi.toFixed(1) + ' dBm' : '') + '</td>' +
            '<td>' + esc(a.last_seen || '') + '</td>';
        table.appendChild(tr);

        // Update map markers
        if (map && lat && lon) {
            var color = altitudeColor(alt);
            if (markers[a.icao_address]) {
                markers[a.icao_address].setLatLng([lat, lon]);
                markers[a.icao_address].setStyle({fillColor: color});
            } else {
                markers[a.icao_address] = L.circleMarker([lat, lon], {
                    radius: 6, fillColor: color, color: '#333',
                    weight: 1, opacity: 1, fillOpacity: 0.9
                }).addTo(map).bindPopup(
                    '<b>' + esc(a.callsign || a.icao_address) + '</b><br>' +
                    'ICAO: ' + esc(a.icao_address) + '<br>' +
                    'Alt: ' + (alt ? Math.round(alt) + ' ft' : '?') + '<br>' +
                    'Spd: ' + (speed ? Math.round(speed) + ' kts' : '?') + '<br>' +
                    'Source: ' + esc(a.source || '?')
                );
            }
            // Trail
            if (!trails[a.icao_address]) trails[a.icao_address] = [];
            trails[a.icao_address].push([lat, lon]);
            if (trails[a.icao_address].length > 50) trails[a.icao_address].shift();
        }
    }

    async function refreshAircraft() {
        if (!window.dashboard || !window.dashboard.isTabAvailable("adsb")) return;
        try {
            var resp = await fetch('/api/aircraft/?max_age=300', { headers: getAuthHeaders() });
            if (!resp.ok) return;
            var data = await resp.json();
            table.innerHTML = '';
            var seen = Object.create(null);
            (data.aircraft || []).forEach(function(a) {
                // One row that cannot be shown never empties the table.
                try { showAircraft(a, seen); } catch (e) { console.error('ADS-B row skipped:', e); }
            });
            // Remove stale markers
            Object.keys(markers).forEach(function(icao) {
                if (!seen[icao]) {
                    map && map.removeLayer(markers[icao]);
                    delete markers[icao];
                    delete trails[icao];
                }
            });
            // Show count
            var countEl = document.getElementById('adsb-count');
            // truncated: the bridge returns the most recently heard aircraft
            // only, and more were heard.
            if (countEl) countEl.textContent = (data.aircraft || []).length + (data.truncated ? '+' : '') + ' aircraft';
        } catch(e) { console.error('ADS-B refresh error:', e); }
    }

    refreshAircraft();
    setInterval(refreshAircraft, 2000);

    // Expose invalidateSize for tab activation (Leaflet needs resize when tab becomes visible)
    window._adsbMapInvalidate = function() {
        initMap();
        if (map) {
            setTimeout(function() { map.invalidateSize(); }, 50);
            setTimeout(function() { map.invalidateSize(); }, 200);
            setTimeout(function() { map.invalidateSize(); }, 500);
        }
    };
})();
