# Redactera updates

页隐桌面版从内置的可信根开始验证更新。安装包及对应源码见 [正式发行](https://github.com/WaterGauge/redactera/releases)。

The desktop app verifies updates using its bundled trusted root. Download installers and corresponding source from [Redactera releases](https://github.com/WaterGauge/redactera/releases).

Versioned root, targets and snapshot files are published under `metadata/`. The daily workflow verifies the signed release metadata before renewing `timestamp.json`.
