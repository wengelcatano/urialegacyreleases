# KEYFORM 1.0.0 — URIA Audio

An original, deterministic piano MIDI idea generator for Windows x64 VST3 hosts.
12 genres, 12 roots, 6 scales, 4/8/16 bar phrases, 8 progression modes, 5 voicing
styles, 8 rhythm modes, optional bass and melody, swing, density, humanization,
gate, register, dynamics and spread. The visible piano roll and MIDI export use
the same generation algorithm. The seed reproduces a pattern; Generate increments it.
The intelligent genre mode is rule-based, not an external AI model.

## FL Studio workflow
1. Install KEYFORM through Uria Legacy. Scan VST3 plugins in FL Studio's Plugin Manager
   if it is not already in the plugin list. Add KEYFORM as a generator.
2. Choose Classic House (or another genre), a root, a scale, and a phrase length.
   Generate variations until the chords and rhythm fit your project.
3. Audition uses the internal synthetic piano monitor and Preview BPM when FL Studio
   supplies processing callbacks; Host Sync follows the project transport and tempo.
4. Drag MIDI from the bottom-right button to your piano roll or use Export MIDI.
   If Windows file drag is not accepted by the host, save the standard .mid file
   and import it using Piano Roll > File > Import MIDI file (or drag the saved file).
5. Use the exported notes with any piano instrument (including URIA). The internal
   piano is a lightweight monitor, not a full sampled instrument.
6. KEYFORM exposes a VST3 MIDI output bus for hosts that route generator event outputs.
   In FL Studio try a wrapper MIDI output port and matching recipient input port.
   Host-specific routing and idle processing may differ; file export is the reliable fallback.
7. All 21 parameters expose stable IDs and standard VST3 edit gestures. Right-click
   controls opens the host context menu when supported. Otherwise use Tools > Last
   tweaked > Create automation clip or Browse parameters in FL Studio.
   Pattern-generation automation is applied at audio block boundaries, not sample-by-sample.

## Build
Run build-windows.cmd on Windows with Visual Studio C++ x64 build tools.
The GitHub Actions workflow builds, smoke-tests and packages the plugin before
the existing URIA Legacy signed release procedure publishes it. The Windows
binary is built without a dynamically linked C++ runtime. Third-party VST3
interface license is included with the bundle. No samples, songs, external
model, network service, or API key is required by the plugin.

The source is supplied as authorized by the owner. Other URIA products and the
repository's signing key remain unchanged. FL Studio itself is not available
on the build runner; native VST3/GUI smoke tests are not a guarantee of every
FL Studio wrapper behavior.
