# steam-release-doctor

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

Una CLI de comprobación previa al lanzamiento para builds de Steam. Apúntala
a la carpeta que estás a punto de subir y revisará de forma estática los
errores mecánicos que suelen colarse en un depot: un `steam_appid.txt`
olvidado, DLL que faltan, símbolos de depuración, archivos secretos, tamaños
de cápsula incorrectos y un borrador de divulgación de IA sin preparar.

Es una herramienta no oficial. No está afiliada a Valve ni cuenta con su
respaldo.

## Requisitos

- Python 3.9 o posterior
- Sin dependencias de terceros (solo la biblioteca estándar de Python)

## Instalación y ejecución

Clona el repositorio y ejecútala directamente:

```bash
python3 steam_release_doctor.py check <build_dir>
```

O instálala y usa el comando de consola:

```bash
pip install .
steam-release-doctor check <build_dir>
```

## Uso

```text
steam-release-doctor check <build_dir> [options]
steam-release-doctor check-scripts <path> [options]
steam-release-doctor init-config [path]
steam-release-doctor completion bash|zsh|fish
steam-release-doctor --version
```

Opciones de `check`:

| Opción | Significado |
| --- | --- |
| `--assets DIR` | Revisa también las imágenes de tienda/biblioteca en `DIR` (tamaños abajo) |
| `--assets-profile default\|release` | Perfil de integridad de imágenes (predeterminado `default`); `release` también informa como error la ausencia de Shortcut Icon, App Icon o Event Cover (requiere `--assets`) |
| `--ai-disclosure FILE` | Comprueba que exista un borrador de divulgación de IA |
| `--require-ai-disclosure` | Trata la falta del borrador de divulgación de IA como error |
| `--store-copy FILE` | Revisa un borrador de texto de la tienda (ver abajo) |
| `--cloud-config FILE` | Revisa un borrador de configuración de Steam Cloud (ver abajo) |
| `--config FILE` | Lee los ajustes de un archivo de configuración (ver `init-config`) |
| `--format text\|json\|github\|sarif\|html` | Formato de salida (por defecto `text`) |
| `--fail-on error\|warning\|never` | Gravedad mínima que hace que el código de salida sea 1 |
| `--max-file-mb N` | Avisa de archivos individuales mayores que `N` MB |
| `--max-total-mb N` | Avisa cuando la build completa supera `N` MB |
| `--expect-exe NAME` | Exige un ejecutable con este nombre |
| `--require-steam-api` | Exige que esté presente la biblioteca de la API de Steam |
| `--ignore GLOB` | Ignora las rutas que coincidan con este patrón glob |
| `--duplicates` | Informa también de archivos duplicados que desperdician espacio del depot |
| `--scripts PATH` | Revisa también los scripts VDF de SteamPipe en `PATH` (ver abajo) |
| `--scan-content` | Con `--scripts` (o `check-scripts`): escanea el contenido de los archivos mapeados en busca de patrones secretos (opcional, ver abajo) |
| `--baseline FILE` | Suprime los hallazgos conocidos registrados en la línea base `FILE` (ver abajo) |
| `--write-baseline FILE` | Registra los hallazgos actuales como JSON de línea base en `FILE` |
| `--output FILE` | Escribe el informe en `FILE` en lugar de la salida estándar (ver abajo) |

`init-config [path]` escribe una plantilla de configuración que puedes editar
y pasar de vuelta con `--config`. Las claves de configuración son `ignore`,
`expect_exe`, `max_file_mb`, `max_total_mb`, `require_steam_api`, `fail_on`,
`assets`, `assets_profile`, `ai_disclosure`, `require_ai_disclosure`, `scripts`,
`store_copy`, `cloud_config`, `scan_content` y `duplicates`. Las rutas relativas de un archivo de
configuración se resuelven respecto a la carpeta de ese archivo, y las
opciones de la línea de comandos tienen prioridad sobre los valores de
configuración. `check-scripts` también acepta `--config` (se aplican las
claves `scan_content` y `fail_on`). Las claves booleanas activadas en el
archivo de configuración también pueden desactivarse desde la línea de
comandos con `--no-duplicates`, `--no-scan-content`,
`--no-require-steam-api` y `--no-require-ai-disclosure`.

`completion bash|zsh|fish` imprime un script de autocompletado del shell en
la salida estándar, por ejemplo
`source <(steam-release-doctor completion bash)`. Completa comandos,
opciones (incluido `-h`), valores de `--format` y `--fail-on`, y rutas
de archivos.

### Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Sin hallazgos en la gravedad de `--fail-on` o superior |
| 1 | Hallazgos en la gravedad de `--fail-on` o superior |
| 2 | Error de uso o de E/S (por ejemplo, la carpeta de build no existe) |

## Qué comprueba

### Carpeta de build

- `steam_appid.txt` olvidado en la build (error). La documentación de Valve
  indica no distribuir este archivo de desarrollo, porque sobrescribe el
  App ID que proporciona Steam.
- Ningún ejecutable encontrado, o falta el ejecutable de `--expect-exe`. Un
  paquete `.app` vacío no cuenta como ejecutable: necesita un ejecutable en
  `Contents/MacOS`.
- Biblioteca de la API de Steam ausente (con `--require-steam-api`) o con una
  arquitectura que no coincide con la del ejecutable.
- DLL que no son del sistema importadas por un ejecutable de Windows (tabla
  de importaciones PE): error si la DLL no está en ninguna parte de la build,
  y advertencia si solo está en una carpeta distinta de la del ejecutable
  (problema de la ruta de búsqueda del cargador).
- Paquetes redistribuibles que implican tus importaciones (SRD086,
  información, un hallazgo por paquete y arquitectura): VC++ 2005-2022,
  DirectX June 2010, .NET Framework y .NET moderno. Las DLL
  redistribuibles no incluidas se informan aquí en lugar de como errores
  de DLL ausente, porque declarar el paquete en la pestaña
  Redistributables de Steamworks también lo resuelve; las copias
  incluidas y los instaladores incluidos se anotan.
- Un único ejecutable enorme de unos 2 GB o más (SRD087, advertencia)
  y rastros de instaladores/descargadores externos, como programas
  setup, installer, downloader, bootstrap, patcher o updater y
  paquetes `.msi`, `.pkg` o `.dmg` (SRD088, advertencia). Se excluyen
  los instaladores redistribuibles comunes conocidos y los instaladores
  ejecutados por un InstallScript.
- Símbolos de depuración y carpetas de Unity `*_DoNotShip` /
  `*_BackUpThisFolder_ButDontShipItWithYourGame`.
- DLL CRT de depuración como `MSVCP*D.dll`, `VCRUNTIME*D.dll` y
  `ucrtbased.dll`, ya vengan incluidas o importadas (SRD061,
  advertencia); pares Unity `<name>.exe` / `<name>_Data` que no
  coinciden (SRD062, advertencia); y binarios Mach-O solo de 32 bits,
  que macOS ya no ejecuta (SRD063, error).
- Restos de desarrollo como `.log`, `.dmp`, `.DS_Store` y archivos similares.
- Archivos especiales como FIFO y archivos de dispositivo, que se informan
  como advertencia y se omiten sin abrirlos.
- Archivos secretos (`.env`, archivos de clave privada) y patrones con aspecto
  de secreto en el contenido de los archivos. Los archivos de hasta 4 MiB se
  escanean sin importar la extensión, excepto los binarios que contienen
  bytes NUL, que se omiten. En archivos más grandes solo se escanean los
  primeros y últimos 512 KiB, y ese escaneo parcial se informa como
  información. Los valores secretos encontrados nunca se imprimen.
- Archivos individuales demasiado grandes, tamaño total de la build y (con
  `--duplicates`) archivos duplicados.
- Archivos vacíos y carpetas vacías.
- Colisiones de nombres que solo difieren en mayúsculas/minúsculas y nombres
  reservados de Windows (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
  `LPT1`–`LPT9`).
- Bit de permiso de ejecución ausente en binarios de Linux/macOS.
- Nombres de archivo que parecen de builds de desarrollo o depuración.

### Imágenes de tienda y biblioteca (`--assets`)

Los archivos de imagen se identifican por palabras clave en el nombre:
`header`, `small`, `main`, `vertical`, `library_capsule`,
`library_header`, `hero`, `logo` y `screenshot`. Los tamaños esperados
siguen la documentación de Steamworks de Valve (vigentes desde agosto de
2024; las dimensiones antiguas ya no se aceptan):

| Recurso | Tamaño |
| --- | --- |
| Cápsula de encabezado | 920×430 |
| Cápsula pequeña | 462×174 |
| Cápsula principal | 1232×706 |
| Cápsula vertical | 748×896 |
| Cápsula de biblioteca | 600×900 |
| Encabezado de biblioteca | 920×430 |
| Hero de biblioteca | 3840×1240 |
| Logo de biblioteca | PNG, 1280 px de ancho o 720 px de alto, con transparencia |
| Capturas de pantalla | Al menos 5, cada una de al menos 1920×1080, 16:9 |

Los tráilers de la misma carpeta (nombres de archivo con `trailer`, o
archivos `.mp4`/`.mov`/`.wmv`) también se comprueban (SRD044-SRD053). La
mayoría de las reglas de tráilers son recomendaciones de Valve, por lo
que son advertencias: contenedor distinto de `.mp4`/`.mov`/`.wmv`,
metadatos no analizables, resolución superior a 1920×1080, relación de
aspecto distinta de 16:9 o 4:3, velocidad de fotogramas fuera de las
familias de 30/60 fps, bitrate medio inferior a 5.000 Kbps, códecs de
vídeo/audio distintos de H.264/AAC y frecuencias de muestreo de audio
distintas de 44/44,1/48 kHz. La ausencia total de tráiler se informa
como información y las capturas duplicadas como advertencia. Los
archivos WMV/ASF también reciben una comprobación de sus
especificaciones internas (resolución, relación de aspecto, velocidad
de fotogramas, bitrate, códecs y frecuencia de muestreo de audio).

Los recursos de la descripción de la tienda en la misma carpeta (nombres
de archivo con `description`, o archivos en una subcarpeta `description/`)
también se comprueban (SRD054-SRD060), todo como advertencias: formato no
compatible (los formatos compatibles son PNG, JPG, GIF, WEBP, MP4 y WEBM),
ancho de imagen inferior a los 1170 px recomendados o superior a 4096 px,
una imagen individual de 5 MB o más, una animación de más de 12 segundos,
capturas de pantalla más GIF de descripción que suman 15 MB o más, y
archivos no analizables. Si no hay recursos de descripción, estas
comprobaciones se omiten.

Los recursos opcionales de la misma carpeta solo se comprueban si están
presentes, así que su ausencia no es un error: Page Background
1438×810, Bundle Header 707×232, App Icon 184×184 JPG, Event Cover
800×450 y Event Header 1920×622. Si un archivo presente tiene un
tamaño incorrecto es un error (SRD026); un App Icon que no sea JPG es
una advertencia (SRD032).

Con `--assets-profile release` (clave de configuración
`assets_profile`), el Shortcut Icon (256×256 o 512×512 ICO/PNG), el
App Icon y el Event Cover —todos marcados como Required en el resumen
de recursos gráficos de Valve— también deben estar presentes: su
ausencia es un error (SRD025), además de las cápsulas, las imágenes de
biblioteca y las 5+ capturas siempre obligatorias. El perfil
predeterminado mantiene la comprobación solo si están presentes, y
Page Background, Bundle Header, Event Header y el icono de Mac siguen
siendo opcionales en ambos perfiles. Un Shortcut Icon dañado o con
formato incorrecto no cuenta como presente. `release` sin `--assets`
es un error de uso.

Los iconos de logros de la misma carpeta también se revisan solo si están
presentes (una subcarpeta `achievements/`, o nombres de archivo que
terminan en `_ACHIEVED` / `_UNACHIEVED`); si no hay iconos, no se informa
de nada. Las parejas que no coinciden son SRD072, el recuento es SRD073
(información resumida, advertencia por encima de 100 logros y error por
encima de 5.000), la reutilización de iconos idénticos byte a byte es
SRD074, y el formato, los iconos no cuadrados o de menos de 64 px son
advertencias SRD075 (con orientación de tamaño como información); los
iconos dañados reutilizan SRD032.

### Divulgación de IA (`--ai-disclosure`)

La encuesta de contenido (Content Survey) de Steam pregunta si tu juego
contiene contenido de IA Pre-Generated (creado con herramientas de IA durante
el desarrollo y distribuido con el juego) o Live-Generated (creado por IA
mientras el juego se ejecuta). Esta herramienta solo comprueba que hayas
preparado un archivo borrador que lo describa; no envía la encuesta por ti.

### Texto de la tienda (`--store-copy`)

`--store-copy FILE` revisa un borrador de texto de la página de la
tienda (SRD064-SRD071). Usa secciones con etiqueta (`Name`,
`Short description`, `About`, `Tags`, `Support`; también funcionan las
etiquetas en coreano y los encabezados Markdown, y el texto sin etiqueta
cuenta como `About`). Un archivo ausente, ilegible o vacío es un error
(SRD064); el resto son advertencias: marcadores TODO/TBD (SRD065),
expresiones de precio o descuento (SRD066), expresiones de fecha o
lanzamiento (SRD067), enlaces o datos de contacto en la descripción y
una sección de soporte sin contacto (SRD068), etiquetas ausentes,
insuficientes, excesivas o duplicadas (SRD069), descripción corta
ausente o demasiado larga, marcado o falta de `About` (SRD070), y falta
del nombre del juego o de texto en inglés (SRD071). Son heurísticas, así
que los precios dentro del juego o las fechas de la historia pueden ser
falsos positivos; suprime los casos confirmados con una línea base.

Las secciones de divulgación (`EULA`, `Third-party account`, `DRM`,
`Anti-cheat`, `Legal lines`; también funcionan las etiquetas en coreano)
también se revisan (SRD082-SRD085): divulgaciones sin decidir
(información si faltan todas, advertencia si faltan algunas), un EULA
que es solo un enlace o muy corto o se menciona en las líneas legales,
una cuenta de terceros sin nombre de proveedor, y DRM o anti-cheat sin
nombre de servicio. Si la build contiene archivos anti-cheat/DRM o un
`EULA*.txt` mientras el borrador dice `none`, esa contradicción es una
advertencia.

Las declaraciones de plataforma, arquitectura e idioma (secciones
`Platforms`, `Languages` y `System requirements`; también funcionan las
etiquetas en coreano) se contrastan con los ejecutables de la build
(SRD089-SRD091): una plataforma declarada sin ejecutable coincidente es
una advertencia (el ejecutable de una plataforma no declarada es
información), las afirmaciones de 64 bits, Apple Silicon, Intel Mac o
ARM64 que ningún ejecutable cumple son advertencias, y los nombres de
idioma desconocidos, duplicados o sin inglés son advertencias, mientras
que un idioma declarado sin evidencia en nombres de archivo es
información.

### Steam Cloud (`--cloud-config`)

`--cloud-config FILE` revisa un borrador de configuración de Steam Cloud
en JSON (SRD076-SRD081; clave de configuración `cloud_config`). Cubre un
borrador ausente, ilegible o no válido (SRD076), la cuota de bytes y el
máximo de archivos (SRD077), las rutas raíz y subdirectorios (SRD078),
los patrones de archivo (SRD079), las restricciones de SO y las
sustituciones de raíz (SRD080), y los archivos de guardado esperados
(SRD081). No lee tus ajustes de Steamworks ni sincroniza ningún archivo.

### Scripts de build de SteamPipe (`check-scripts`, `--scripts`)

`check-scripts <path>` revisa estáticamente los scripts de build VDF de
SteamPipe antes de ejecutar SteamCMD. `<path>` es un único archivo de script
o una carpeta que contiene scripts `app_build*.vdf`. `check --scripts <path>`
ejecuta las mismas comprobaciones de scripts junto con las de la carpeta de
build. Los formatos de salida (`--format`), `--fail-on` y el contrato de
códigos de salida son los mismos que en `check`.

- Los errores de sintaxis VDF y las claves duplicadas (como entradas
  repetidas de `FileMapping` o `FileExclusion`) se conservan y se revisan,
  no se descartan en silencio.
- Coherencia de `AppID`, `Depots` y `DepotID` entre el script de la app y
  cada script de depot.
- `ContentRoot` debe existir. Las rutas relativas se resuelven desde la
  carpeta del script; un `ContentRoot` a nivel de depot también se resuelve
  desde la carpeta del script de la app.
- `SetLive` con valor `default` es un error (la rama por defecto no puede
  ponerse en vivo desde un script). Las builds `Preview` y `Local` producen
  advertencias.
- Coincidencias de `FileMapping`, `Recursive` y patrones `FileExclusion`:
  se informan los mapeos que no coinciden con nada y los archivos bajo
  `ContentRoot` que ningún depot mapea.
- El conjunto final de archivos de cada depot se revisa en busca de restos
  que no deben distribuirse: `steam_appid.txt`, símbolos de depuración
  `*.pdb`, archivos secretos y carpetas `*_DoNotShip` de Unity. Los restos
  de desarrollo mapeados (como `.log` y `.DS_Store`) y otros símbolos de
  depuración (`.ilk`, `.dSYM`, `.debug`) producen advertencias, al igual
  que un conjunto final de depot sin ningún ejecutable (lo que puede ser
  correcto para un depot solo de contenido).
- Con `--scan-content` (opcional, desactivado por defecto), también se
  escanea el contenido de los archivos mapeados finales en busca de patrones
  con aspecto de secreto, con las mismas reglas que el escaneo de la carpeta
  de build: los valores secretos coincidentes nunca se imprimen, y los
  archivos grandes solo se escanean parcialmente, lo que se informa como
  información. Funciona con `check-scripts --scan-content` y con
  `check --scripts <path> --scan-content`.
- Los archivos `InstallScript` deben existir, estar incluidos por un mapeo y
  contener una sección `Run Process`. También se informan las entradas
  `FileProperties`, las claves desconocidas (posibles erratas) y los nombres
  de script que rompen la convención `app_build_<AppID>` /
  `depot_build_<DepotID>`.

Los scripts de ejemplo están en `example/steam-scripts/`. Los ID `1234560`
y `1234561` de allí son marcadores de posición, no App o Depot ID reales;
sustitúyelos por los tuyos.

## Ejemplo de CI (GitHub Actions)

```yaml
- name: Check Steam build folder
  run: |
    python3 steam_release_doctor.py check build/windows \
      --assets marketing/steam \
      --ai-disclosure docs/ai-disclosure.md \
      --require-ai-disclosure \
      --format github
```

Con `--format github`, los hallazgos se emiten como anotaciones de GitHub
Actions, y el código de salida hace fallar el trabajo cuando los hallazgos
alcanzan la gravedad de `--fail-on`.

El repositorio también incluye una GitHub Action compuesta que ejecuta la
misma comprobación:

```yaml
- name: Check Steam build folder
  uses: sik8h/steam-release-doctor@main
  with:
    build-dir: build/windows
    assets: marketing/steam
    ai-disclosure: docs/ai-disclosure.md
    fail-on: error
    extra-args: --require-ai-disclosure
```

Entradas de la Action:

- `build-dir` (obligatoria): ruta de la carpeta de compilación a comprobar.
- `assets`: ruta opcional de la carpeta de ilustraciones de la tienda y la
  biblioteca de Steam.
- `ai-disclosure`: ruta opcional del archivo de declaración de divulgación
  de IA.
- `fail-on`: gravedad que hace fallar la comprobación (`error`, `warning` o
  `never`; por defecto `error`).
- `extra-args`: argumentos adicionales que se añaden al comando de
  comprobación, divididos por espacios y sin expandir patrones glob. Pasa
  solo valores que controles; los argumentos con espacios no se admiten aquí.

## pre-commit

Este repositorio también proporciona un hook de
[pre-commit](https://pre-commit.com/) que ejecuta
`steam-release-doctor check` sobre tu carpeta de build. Añádelo a tu
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/sik8h/steam-release-doctor
    rev: <commit-or-tag> # pin to a revision that contains the hook
    hooks:
      - id: steam-release-doctor
        args: [build/windows]
```

El hook no recibe los nombres de archivo en staging
(`pass_filenames: false`) y se ejecuta en cada commit
(`always_run: true`), así que la carpeta de build debe indicarse en
`args`. Ahí también puedes añadir otras opciones de `check`, por
ejemplo `args: [build/windows, --assets, marketing/steam,
--require-ai-disclosure]`. El hook hace fallar el commit cuando los
hallazgos alcanzan la gravedad de `--fail-on` (código de salida 1);
consulta los códigos de salida más arriba.

## Línea base y salida SARIF y HTML

Si tu build ya tiene hallazgos conocidos que aún no puedes corregir,
regístralos una vez como línea base:

```bash
python3 steam_release_doctor.py check build/windows \
  --write-baseline baseline.json
```

Después pasa la línea base en CI para que solo los problemas nuevos hagan
fallar el trabajo:

```bash
python3 steam_release_doctor.py check build/windows \
  --baseline baseline.json --format github
```

- `--baseline FILE` suprime los hallazgos cuyo código de comprobación y
  ruta coinciden con una entrada de la línea base. El número de hallazgos
  suprimidos siempre se muestra; nada se suprime en silencio. Las entradas
  de la línea base que ya no coinciden con ningún hallazgo se informan como
  información, para que puedas eliminarlas.
- Un archivo de línea base mal formado es un error y termina con código 2.
- `--format sarif` emite SARIF 2.1.0, que puede subirse a GitHub code
  scanning (por ejemplo con `github/codeql-action/upload-sarif`) para que
  los hallazgos aparezcan en la pestaña Security del repositorio.
- `--format html` emite un único informe HTML autónomo, sin recursos
  externos: un resumen y una tabla de hallazgos, con los hallazgos
  suprimidos por la línea base en una sección plegada. Las rutas largas se
  ajustan dentro de la tabla, que incluye alcances de columna y un título
  para lectores de pantalla. Con `--assets` también incluye una hoja
  de contacto de vista previa de cápsulas: una tarjeta por ranura de
  recurso con la imagen real incrustada, el nombre de archivo, el
  tamaño real y el requerido, el formato, el peso y el estado; las
  ranuras ausentes muestran un marcador vacío, la cápsula pequeña se
  muestra también en los tamaños 184×69 y 120×45 que Steam genera, y
  el logo va sobre un tablero de transparencia. Solo se incrustan
  imágenes PNG/JPG, hasta 5 MiB por archivo y 20 MiB en total (máximo
  10 capturas), con el motivo de cada omisión. También muestra siete
  maquetas aproximadas de tienda y biblioteca con la imagen
  representativa de cada ranura: parte superior de la página de la
  tienda, fila de búsqueda/lista, carrusel principal, tarjeta de
  oferta, cuadrícula de biblioteca, jugado recientemente y detalle de
  biblioteca (hero con logo superpuesto y guía de zona segura). Son
  aproximaciones, no la disposición exacta de Steam. Las miniaturas
  cambian la captura destacada (hasta cinco), el detalle de biblioteca
  ofrece cinco posiciones del logo y un interruptor de zona segura, y un
  Page Background presente se aplica tras la parte superior de la tienda.
  El informe contiene por tanto tu arte original; tenlo en cuenta al
  compartirlo.
- `--output FILE` escribe el informe en `FILE` en cualquier formato de
  salida. Si no se puede escribir el archivo, la herramienta termina con
  código de salida 2.

Por ejemplo, guarda el informe HTML como artefacto de CI:

```yaml
- name: Save HTML report
  if: always()
  run: |
    python3 steam_release_doctor.py check build/windows \
      --format html --output steam-report.html
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: steam-release-report
    path: steam-report.html
```

## Contrato de estabilidad (1.x)

La versión 1.0.0 declara una interfaz estable para la serie 1.x:

- Los nombres de comandos, las opciones, los códigos de salida (0 pasa,
  1 findings, 2 error de uso/entrada-salida), los códigos de comprobación
  (`SRDxxx`) y las claves del esquema JSON no cambiarán de forma
  incompatible dentro de 1.x.
- Se pueden añadir nuevas comprobaciones y nuevas opciones en versiones
  menores.
- Si la severidad de una comprobación existente cambia, el cambio se
  indicará explícitamente en el CHANGELOG.
- Rangos de códigos de comprobación: carpeta de build SRD001-SRD091,
  scripts de SteamPipe SRD100-SRD147 (incluido el código de línea base
  SRD140), 139 códigos de comprobación en total. Las condiciones de
  plataforma como `[$WIN32]` no se pueden evaluar localmente, así que
  las entradas condicionales se informan como SRD147 info y no se
  tratan como incondicionales.
- Claves de salida JSON: nivel superior `tool`, `version`, `build_dir`,
  `summary`, `findings`, `suppressed_findings`; `summary` tiene `files`,
  `total_bytes`, `errors`, `warnings`, `infos`, `suppressed`; cada
  finding tiene `code`, `severity`, `path`, `message`, `hint`. En
  `check-scripts`, el valor de `build_dir` es la ruta de la carpeta de
  scripts.

## Limitaciones

- Solo comprobaciones estáticas: la herramienta nunca ejecuta tu juego.
- La comprobación de DLL lee la tabla de importaciones PE, así que no ve las
  bibliotecas cargadas dinámicamente en tiempo de ejecución.
- El escaneo de patrones secretos en archivos de más de 4 MiB solo cubre los
  primeros y últimos 512 KiB, así que un secreto oculto en el medio de un
  archivo grande puede pasar desapercibido.
- Las comprobaciones de scripts son solo locales: si los depots están
  registrados en App Admin, incluidos en paquetes, o si existe una rama
  `SetLive`, no puede verificarse localmente.
- Aún no verificado en una máquina Windows real.
- Valve puede cambiar los tamaños de imagen y el texto de la encuesta en
  cualquier momento. Vuelve a revisar la documentación oficial antes de
  enviar.

## Documentación oficial

- Resumen de recursos gráficos: https://partner.steamgames.com/doc/store/assets
- Encuesta de contenido (incluida la divulgación de IA): https://partner.steamgames.com/doc/gettingstarted/contentsurvey
- Resumen de la API de Steamworks (incluido `steam_appid.txt`): https://partner.steamgames.com/doc/sdk/api
- Subida a Steam (scripts de SteamPipe): https://partner.steamgames.com/doc/sdk/uploading
- Scripts de instalación: https://partner.steamgames.com/doc/sdk/installscripts

## Licencia

MIT. Consulta [LICENSE](LICENSE).
