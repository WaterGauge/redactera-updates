# Redactera updates

This repository is reserved for signed desktop update metadata. Updates are not active yet. Download the current release from [Redactera releases](https://github.com/WaterGauge/redactera/releases).

The desktop app starts with a trusted root bundled in the application. Versioned root, targets and snapshot files will be published under `metadata/`. The timestamp is published last.

The renewal tool checks the signed metadata before issuing a timestamp. The workflow template stays outside the active workflows directory until deployment.
