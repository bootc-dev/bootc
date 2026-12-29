# Journal entries

bootc logs its main operations to the systemd journal with a `MESSAGE_ID`
field, so that tools can find them without parsing the message text:

```
journalctl MESSAGE_ID=26f3b1eb24464d12aa5e7b544a6b5468
```

Each entry also carries `bootc.*` fields, which the journal stores as
`BOOTC_*`, for example `BOOTC_BACKEND`. Use `journalctl -o json` or
`journalctl -o verbose` to see them.

Rollback, switch and `bootc image set-unified` log the same `MESSAGE_ID` on
the ostree and composefs backends. `BOOTC_BACKEND` is `ostree` or
`composefs`. The other fields can differ between backends:

- Switch entries carry `BOOTC_OLD_IMAGE_REFERENCE`,
  `BOOTC_NEW_IMAGE_REFERENCE` and `BOOTC_NEW_IMAGE_TRANSPORT` on both
  backends.
- Rollback entries carry `BOOTC_ROLLBACK_TYPE`, which is `rollback` or
  `revert` (a second `bootc rollback` that cancels a queued one). On
  composefs, `BOOTC_TARGET_DEPLOYMENT` names the deployment that boots next.
  On ostree, `BOOTC_MANIFEST_DIGEST` names the rollback image.

## Message IDs

| Event | `MESSAGE_ID` |
|---|---|
| `bootc rollback` | `26f3b1eb24464d12aa5e7b544a6b5468` |
| `bootc rollback` discarding a staged composefs deployment | `7f44769a86f540dbbe7c9859c0f17554` |
| `bootc switch` | `4f8b4059a182402ab8fc4de10601a829` |
| `bootc switch --mutate-in-place` | `ad751f1447e04402842c67192f0edce1` |
| `bootc image set-unified` | `3ddaf888e0e64c28b56edb0ae21039f4` |
| `bootc upgrade` (composefs) | `d6c0c2cfcc5f4a9081c3219de5d4cb96` |
| Booted image, from `bootc-log-boot.service` | `66797517e29842bfa048064146ec92c2` |
| Failure to enter the `install_t` SELinux domain | `6ef49a449e1140d8835ada26ce80e0b9` |
| composefs deployment with no origin file | `d264f924dadb4c31bff0412107d391fb` |
| Deploying an image (ostree) | `257e01d334784afbafb77de680a44977` |
| Staging an image (ostree) | `bae7512f8c7b42b790d3b4e5cfa700cc` |
| Pulling a new image (ostree) | `2431270ad0044b198898819f8c9dcbd2` |
| Image already present (ostree) | `7f4cf2faa05b4ee5a5d2ad926ef78212` |
| Image import complete (ostree) | `01d27c007bc045c3a061aaa15d38d685` |
| Cleaning up old images and deployments (ostree) | `08d0a32b0cd14da0ab8d82c9048c2b06` |
| Pulling logically bound images | `2cb4e6faff354420a7374d4ae5cceb60` |
| `bootc install to-disk` | `f389abf28c994cd1bf941d811d337c26` |
| `bootc install to-filesystem` | `109006e58948428ebbd00752d86ba6dd` |
| `bootc install to-existing-root` | `ab768975882044d49f9d8966215c3c9e` |
| `bootc install finalize` | `6ee3439755fc421b96b2718d6de10cb7` |
| Install completion | `882394fc522346509cc5bac7195d7460` |
| composefs bootloader setup | `754463207e0140dca0ca3222cefd65e4` |
| Deleting a composefs deployment | `01947258cc594183adcab1fc177be69a` |
| Finalizing a staged composefs deployment | `03138e8ea1bd411cb431bcfc6fe29782` |
| composefs repository garbage collection | `36e7cf2a07eb467c83dc7a4235368603` |
| composefs repository initialization | `cb49778835514222800783b7a1ab9d53` |
| Pulling an image into composefs | `34c619bab9ff476cbb620b12adf4b8c9` |
| Initializing a `/var` filesystem from the image | `a3dbd7d2ce1341feb6f6003a98eb6657` |

## Changes from earlier releases

Earlier releases wrote every field with an `F_` prefix: `F_MESSAGE_ID`
instead of `MESSAGE_ID`, and `F_BOOTC_*` instead of `BOOTC_*`. Most earlier
IDs are 33 hex characters, which systemd does not accept as an ID, so
`journalctl MESSAGE_ID=...` and the message catalog never matched them.
Several events also shared an ID, or logged a different ID per backend.
The IDs that changed:

| Earlier `MESSAGE_ID` | Current `MESSAGE_ID` |
|---|---|
| `6f5e4d3c2b1a0f9e8d7c6b5a4e3d2c1b0` (composefs rollback) | `26f3b1eb24464d12aa5e7b544a6b5468` |
| `26f3b1eb24464d12aa5e7b544a6b5468` (composefs, discarding a staged deployment; ostree rollback keeps this ID) | `7f44769a86f540dbbe7c9859c0f17554` |
| `7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1` | `4f8b4059a182402ab8fc4de10601a829` |
| `3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7` | `ad751f1447e04402842c67192f0edce1` |
| `1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d` (ostree set-unified) | `3ddaf888e0e64c28b56edb0ae21039f4` |
| `2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e` (composefs set-unified) | `3ddaf888e0e64c28b56edb0ae21039f4` |
| `9c8d7f6e5a4b3c2d1e0f9a8b7c6d5e4f3` | `d6c0c2cfcc5f4a9081c3219de5d4cb96` |
| `9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3` | `257e01d334784afbafb77de680a44977` |
| `8f7a2b1c3d4e5f6a7b8c9d0e1f2a3b4c` | `bae7512f8c7b42b790d3b4e5cfa700cc` |
| `6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0` (pulling a new image) | `2431270ad0044b198898819f8c9dcbd2` |
| `5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9` | `7f4cf2faa05b4ee5a5d2ad926ef78212` |
| `4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8` | `01d27c007bc045c3a061aaa15d38d685` |
| `2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6` | `08d0a32b0cd14da0ab8d82c9048c2b06` |
| `1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5` | `2cb4e6faff354420a7374d4ae5cceb60` |
| `8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2` | `f389abf28c994cd1bf941d811d337c26` |
| `9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3` | `109006e58948428ebbd00752d86ba6dd` |
| `7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1` | `ab768975882044d49f9d8966215c3c9e` |
| `6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0` (`bootc install finalize`) | `6ee3439755fc421b96b2718d6de10cb7` |
| `0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4` | `882394fc522346509cc5bac7195d7460` |
| `1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5` | `754463207e0140dca0ca3222cefd65e4` |
| `2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6` | `01947258cc594183adcab1fc177be69a` |
| `0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4` | `03138e8ea1bd411cb431bcfc6fe29782` |
| `3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7` | `36e7cf2a07eb467c83dc7a4235368603` |
| `5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9` | `cb49778835514222800783b7a1ab9d53` |
| `4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8` | `34c619bab9ff476cbb620b12adf4b8c9` |

To match entries from both old and new releases, query both:

```
journalctl F_MESSAGE_ID=7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1 + MESSAGE_ID=4f8b4059a182402ab8fc4de10601a829
```

`bootc-log-boot.service` already wrote unprefixed fields, so its entries do
not change.

## See also

- [`man bootc-rollback`](man/bootc-rollback.8.md)
- [`man bootc-log-boot.service`](man/bootc-log-boot.service.5.md)
- systemd.journal-fields(7), for the fields that journald defines
