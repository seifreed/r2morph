## CI exact-main verde del cierre — 2026-12-08

El CI exact-main [`47978667151`](https://github.com/seifreed/r2morph/actions/runs/47978667151)
pasó 24/24 jobs sobre `51d4f0972c3cdf013078cd0c91bf0a9305de2007`. Incluye las
matrices Python 3.12–3.15 en Linux, Windows, macOS ARM e Intel, más integración,
smoke del producto y wheel instalado, lint, mypy y property/fuzz. Confirma la
compatibilidad de Python 3.15 en los cuatro entornos CI y el cierre del gate
acotado documentado abajo. El agregador del workflow diferencial previo sigue
en cola; sus ocho jobs de plataforma ya pasaron y el informe se reprodujo
localmente con `scripts/platform_evidence.py`.

## Cierre de paridad acotada de plataforma — 2026-12-08

El run exact-main [`47974564937`](https://github.com/seifreed/r2morph/actions/runs/47974564937)
pasó los ocho grupos: macOS ARM64, macOS x86-64, Windows PE, Windows ARM64 PE,
ELF ARM64, ELF ARM32/QEMU, ELF x86-32 y ELF x86-64. Sus JUnit archivados suman
583 casos, 254 comprobaciones por pase y cero fallos, errores o skips. El
agregador oficial `scripts/platform_evidence.py` reproduce el resumen completo,
vinculado al SHA medido `45fd69304ba7f27ca5ea641059d8d5588750fb89`, en
[`docs/platform-evidence-summary-47974564937.json`](docs/platform-evidence-summary-47974564937.json).
Las pruebas nuevas validan cada grupo y ejecutan el gate 1.0. El criterio queda
completo solo para el smoke acotado; no afirma paridad general ni amplía la
matriz de soporte. Los resultados de resistencia publicados siguen fuera del
alcance y Binary Ninja continúa opcional/no disponible.

## Corrección de validación del smoke Windows PE — 2026-12-08

El run exact-main [`47973678921`](https://github.com/seifreed/r2morph/actions/runs/47973678921)
ejecutó 124 casos PE, con cero fallos, errores u omisiones y todos los nombres
requeridos presentes. El validador todavía rechazaba el JUnit porque exigía que
el total de casos coincidiera con una lista manual obsoleta de 73 entradas,
aunque la matriz ya contiene casos parametrizados y 83 requisitos de contrato.
Se quitó esa comparación de total fijo y se mantiene la comprobación individual
de todos los casos requeridos. La prueba de contrato cubre ese criterio. El
smoke Windows PE y su validador ya
pasaron en [`47974564937`](https://github.com/seifreed/r2morph/actions/runs/47974564937);
el JUnit archivado registra 124 casos, cero fallos, cero errores y cero skips.
Los ocho grupos de plataforma ya pasaron en `47974564937`; el agregador de GitHub
sigue en cola, pero el resumen completo se regeneró y validó localmente con el
agregador oficial. El CI exact-main posterior `47978667151` pasó 24/24 jobs.

## Corrección del filtro del smoke Windows PE — 2026-12-08

El run exact-main [`47972303156`](https://github.com/seifreed/r2morph/actions/runs/47972303156)
pasó los 123 tests seleccionados del smoke Windows PE, pero el validador
detectó que faltaba el caso requerido de InstructionSubstitution PE x86-64.
El nodo estaba en los argumentos de pytest, aunque no en el filtro `-k`, que
también lo excluía. El filtro ahora incluye el caso y la prueba de contrato
comprueba tanto el nodo como el filtro. Los tests del gate y del contrato pasan
56/56 en Python 3.15.2; falta repetir el workflow exact-main para validar el
JUnit corregido y generar el agregado.

## Corrección de InstructionExpansion para x86 — 2026-12-08

La campaña exact-main `47969551704` (SHA `5403bfa6`) encontró que el reemplazo
`add reg, reg; nop` no cabía en el `shl reg, 1` de dos bytes presente en ELF
x86-32, y el test PE x86 pedía una transformación `imul` que se excluyó por
diferencias en CF/OF. El pase ahora usa `add reg, reg`, conserva el tamaño de la
instrucción x86-32 y compara CF/OF/SF/ZF/PF en casos límite con Unicorn; el byte
sobrante en x86-64 sigue rellenándose con NOP dentro del rango original. La
fixture PE ahora ejercita `shl` y alcanza el tamaño mínimo de función de 20
bytes, sin relajar la exclusión de `imul`. Pasan 2 pruebas PE con Wine, 4 casos
ELF x86-32/x86-64 en Linux x86-64 y 2 pruebas unitarias. El run posterior
[`47971281369`](https://github.com/seifreed/r2morph/actions/runs/47971281369)
pasó 123 casos del smoke Windows PE, incluidos los de x86 corregidos, pero su
validador detectó que faltaba ejecutar el caso requerido de InstructionSubstitution
PE x86-64; el workflow y su prueba de contrato se corrigen en el siguiente
avance.

## Corrección de dependencias del diferencial Windows ARM64 PE — 2026-12-08

El job de Windows ARM64 no instalaba LIEF aunque sus pruebas PE dependen de él
para comprobar relocaciones, unwind metadata e imports IAT. Sin el parser, los
pases afectados rechazaban la imagen con cero mutaciones y la prueba de
SelfModifyingCode no encontraba los imports; esos fallos eran de preparación del
runner, no evidencia válida sobre las transformaciones. El job instala LIEF
explícitamente. El job `Native Windows ARM64 PE differential` de CI exact-main
[`47969551704`](https://github.com/seifreed/r2morph/actions/runs/47969551704)
pasó 17/17 casos, con cero errores, fallos o skips; incluye BlockReordering,
CodeMobility, FunctionOutlining y SelfModifyingCode. El JUnit está archivado
como artefacto del run. La campaña completa sigue en curso y la paridad general
permanece abierta.

## Corrección — referencias de datos en Mach-O ARM32 APIHashing — 2026-12-08

El CI Linux con radare2 6.2.6 reportó referencias de datos desde
`__la_symbol_ptr` como xrefs del stub `puts`; APIHashing las trataba como
llamadas y abortaba antes de validar el `BL` real. Ahora omite únicamente
xrefs cuya región está marcada explícitamente como no ejecutable, y sigue
rechazando referencias ejecutables que no sean llamadas A32 verificadas. El
fixture movió el destino del salto protector fuera del stub para que no cree un
xref de código ambiguo y el nuevo destino retorna con `bx lr`. README y digest
del fixture se actualizaron con el cambio. La reproducción Linux pasa en el
contenedor radare2 6.2.6 +1; las pruebas también normalizan las VAs preferidas
que informa esa build en comparación con los offsets del fixture y derivan el
LR esperado desde la base virtual de `__text` (Homebrew informa direcciones
relativas). Pasan 9 pruebas APIHashing Mach-O en Linux y 2 casos opcionales se
omiten; queda esperar CI exact-main y la campaña diferencial del nuevo commit.

## Corrección de fixture Mach-O ARM64 — 2026-12-08

La evidencia macOS ARM64 de `47953544536` encontró que el fixture de
StackStrings sumaba siempre la base de imagen al `ptr` que devolvía radare2.
El runner compila radare2 6.2.6 desde el tag y puede entregar ya una VA
preferida; Homebrew local entrega un RVA. El fixture ahora convierte solo
cuando el puntero todavía es relativo, evitando duplicar la base y conservando
la cobertura de ambas representaciones. La suite local del módulo pasa 5/5 y
el caso de fallback pasa 10/10 repeticiones; falta validar el fix en CI.

## Corrección de evidencia diferencial — 2026-12-08

La campaña `47951960544` expuso dos huecos en los runners ELF: ARM64 no
seleccionaba 11 casos exigidos (rechazos/rollback de ImportObfuscation y
CodeVirtualization), y el runner ARM32 referenciaba cuatro node IDs que ya no
existían, por lo que pytest producía un JUnit vacío. ARM64 ahora ejecuta los
módulos completos de esas dos áreas y ARM32 apunta a los nombres de prueba
vigentes. Un contrato unitario resuelve cada node ID explícito del workflow
contra su función Python para evitar regresiones de selección. La validación
local focalizada pasa; falta CI exact-main y la nueva campaña antes de aceptar
evidencia o cerrar `cross_platform_parity`.

## Verificación — 2026-12-08

CI encontró que el doble unitario `_Arm64ReferenceBinary` no implementaba
`get_arch_info`, método requerido por el fallback Mach-O de StackStrings. El
fixture declara ahora formato ELF para probar explícitamente la ruta genérica
de rechazo. El error no cambia el comportamiento de `Binary` en producción.
El host no tenía pytest en su entorno por defecto; en un entorno aislado con
Python 3.15.2 y las dependencias de ejecución, los seis tests de
`test_stack_strings_arm64.py` pasan. La suite unitaria exact-main sigue
pendiente en CI.

## Verificación — 2026-12-08

El CI exact-main `47941298528` encontró tres errores de mypy en el builder
Mach-O i386: el helper de normalización devuelve `int | None`, mientras que
las variables de entrada eran `int`. El builder ahora conserva direcciones
validadas en variables separadas y usa esas coordenadas al codificar el stub;
el rechazo de dominios no mapeables permanece. El CI también encontró que
`_verify_arm32_macho_section` requiere la excepción local de Ruff `PLR0917`
por sus argumentos de contexto. `mypy` pasa en el módulo; Ruff pasa excluyendo
siete avisos `RUF100` preexistentes en la versión local 0.14.14; Black y
`git diff --check` pasan. Falta CI exact-main sobre estos arreglos.

## Avance — 2026-12-08

Se corrigieron supuestos de direccionamiento y descubrimiento de funciones que
rompían las pruebas de previews acotados entre runners. `ImportObfuscation ×
Mach-O × ARM32/A32` ahora puede recuperar un `BL` directo si radare2 omite los
xrefs, tras verificar los bytes y las correspondencias de `__text` y `__stubs`
contra el Mach-O y R2; rechaza ambigüedades. La detección del ejecutable lee el
header del archivo, y las pruebas i386/ARM32 derivan la VA del stub desde la
sección analizada. `SelfModifyingCode` normaliza RVA/VA probadas en Mach-O i386
y x86-64, y su fixture PE ARM64 registra el leaf conocido si R2 no lo descubre.

Las suites focalizadas de ImportObfuscation pasan 7/7 en Python 3.12 y 3.15;
las de SelfModifyingCode pasan 12/12 en macOS y 12/12 en Linux, Python 3.12.
Ruff, Black y `git diff --check` pasan. Esto corrige los casos de prueba
afectados sin ampliar la matriz de soporte ni afirmar ejecución ARM nativa;
queda pendiente CI exact-main de este avance.

## Avance — 2026-12-07

El smoke diferencial PE x64 en macOS ARM64 fallaba porque la binding Python
`keystone-engine` podía estar instalada mientras su `libkeystone.dylib` no era
visible para Python. El job instala la biblioteca Homebrew y exporta su ruta
antes de instalar/probar el wheel. El contrato de workflow exige este paso.
El test de cave entrante también verifica que la cave señalada concretamente
se excluye, sin asumir que no quede otra cave elegible cuando varía el análisis
de radare2. Las 5 pruebas PE x64 y los 25 contratos de toolchain pasan localmente
con la ruta nativa configurada; Windows/macOS hosted CI debe confirmar.

## Avance — 2026-12-07

`SelfModifyingCode × Mach-O × ARM64` ya obtiene direcciones de stubs desde
`__stubs` y las tablas de símbolos indirectos del Mach-O, en vez de depender
de que `iij` exponga `plt`. Solo acepta los dos símbolos indefinidos requeridos
si sus instrucciones `ADRP/LDR/BR` y su puntero PC-relative coinciden con la
entrada de la tabla lazy/non-lazy; import duplicado, puntero ambiguo o tabla
inválida siguen fallando cerrado. Una regresión simula metadatos `iij` sin
`plt`; las 11 pruebas SMC Mach-O ARM64 pasan en Python 3.14.10 y en un árbol
wheel con Python 3.12.10/R2 6.2.6. Ruff, Black, mypy y diff-check pasan. La
causa exacta del fallo del runner CI todavía no está verificada; falta ejecutar
la corrección en CI exact-main.

## Avance — 2026-12-07

El preview `CodeVirtualization × PE × ARMNT Thumb` mezclaba RVA con VA
preferida cuando radare2 cargaba el PE en Windows: la prueba emulaba bytes
leídos desde `0x1000` como si estuvieran en `0x401000` y los hooks de
rollback no interceptaban escrituras en esa coordenada. El preview ahora
resuelve el bias permitido (`0` o `ImageBase`) comparando `.text` de radare2
con el parser PE, usa direcciones nativas de R2 para IO/validación/rollback y
conserva los RVA en registros de mutación. Se añadieron pruebas para ambos
dominios y equivalencia de los bytes del parche; 20 pruebas focalizadas pasan
en Python 3.14.10, Ruff, Black, mypy de los módulos y `git diff --check`.
Falta confirmación en un runner Windows.

## Avance — 2026-12-07

Los cinco fallos del smoke Mach-O ARM32/A32 en macOS ARM64 eran suposiciones
de las pruebas: radare2 devolvía VAs preferidas mientras el harness usaba
offsets de archivo para localizar funciones, caves y escrituras. Los tests
ahora convierten los offsets de `__text` a la dirección VA del análisis y
buscan el target SMC por símbolo, manteniendo la emulación en el offset de
archivo del fixture. El rechazo de función parcial valida el target concreto
y sus bytes, sin exigir que el pase no mute otras funciones descubiertas por
radare2. Los 16 casos ARM32 focalizados pasan en Python 3.12.10 con wheel y
Python 3.14.10 en fuente; Ruff y `git diff --check` pasan. Un smoke más amplio
de 86 casos tuvo 85 aprobados y un fallo PE x64 ajeno a este cambio.

## Avance — 2026-12-07

Los fallos diferenciales Linux de `ShortJumpPatching × ELF × AArch64` y
`SelfModifyingCode × ELF64 AArch64` tenían dos causas en la interpretación de
radare2: podía devolver RVA o VA preferida, y `isj` incluye mapping symbols
de tamaño cero como `$d.2` sobre el cave. Los offsets de archivo y la comprobación
de relocaciones ahora consideran ambas formas de dirección y rechazan matches
ambiguos; la selección de caves ignora solo mapping symbols `$x`/`$d` de tamaño
cero y conserva los bloqueos por rangos no vacíos. Se añadieron regresiones
para las formas de dirección y se hizo dinámica la dirección del cave en el
test. El agente reprodujo los fallos en Ubuntu ARM64 y reporta que los dos
archivos pasan 20 pruebas allí; en macOS pasan 19 y se omite la ejecución
nativa. Pendiente confirmar en CI exact-main.

## Avance — 2026-12-07

`StackStrings × PE32+ × AArch64` ya tolera que radare2 reporte un xref para
`ADRP` y otro para el `ADD` del mismo setup de argumento: valida ambos contra
la misma secuencia continua `ADRP/ADD/BL` y deduplica por función, inicio y
destino de llamada. Sigue rechazando xrefs inválidos o llamadas distintas.
El caso Windows mostraba el literal, el setup y el `BL` correctos; la
precondición anterior `len(references) == 1` impedía la mutación. Se añadieron
regresiones para duplicados válidos y llamadas distintas; pasan 7 pruebas
focalizadas en Python 3.14.10, Ruff, Black, mypy del módulo y
`git diff --check`. Falta confirmar el comportamiento en Linux/Windows CI.

## Avance — 2026-12-07

`RegisterSubstitution` omite funciones PE inferidas fuera de bytes ejecutables
respaldados por archivo. Radare2 podía extender una función sobre la cola virtual
de `.text`, y el writer rechazaba escrituras fuera del contenido del archivo,
provocando además que fallara la restauración. El test ARMNT Thumb confirma que
el preview solo reescribe los dos registros locales previstos. También actualicé
el contrato de madurez obsoleto que aún esperaba gaps de PE/Mach-O ya cubiertos.
La suite unitaria completa pasa en Python 3.15.2 (6.371 pasaron, 7 omitidos) y
la integración completa en Python 3.14.10 (2.010 pasaron, 249 omitidos). Ruff,
Black, mypy del módulo afectado, actionlint, matriz y contrato de release pasan.
El CI exact-main sigue pendiente.

## Avance — 2026-12-07

Los harnesses de las pruebas `StackStrings × ELF × ARM32` y
`SelfModifyingCode × ELF32 ARM/A32` ahora toman la dirección efectiva de las
funciones analizadas por radare2 y normalizan RVA frente a VA preferida antes
de llamar a Unicorn o inyectar el fallo de rollback. Esto elimina dos
suposiciones de direcciones que diferían entre Linux y macOS sin alterar la
lógica productiva ni las aserciones de semántica y rollback. Las 21 pruebas
focalizadas pasan localmente en Python 3.14.10; CI exact-main debe confirmar el
comportamiento en Linux/QEMU. No se afirma ejecución ARM32 nativa.

## Avance — 2026-12-07

El workflow diferencial añade la ejecución del fixture `SelfModifyingCode ×
ELF64 AArch64` en Linux ARM64 y compara el código de salida y streams con el
original. No añade una prueba ARM32 en QEMU user-mode: el entorno no ofrece la
operación `cacheflush` necesaria, por lo que la transformación aborta de forma
segura. ARM32 continúa validado con Unicorn, que modela la solicitud pero no el
efecto del kernel. La nueva ejecución AArch64 requiere CI exact-main; la paridad
global continúa abierta.

## Avance — 2026-12-07

`SelfModifyingCode × ELF64 AArch64` y `× ELF32 ARM/A32` añaden previews
experimentales de `ET_EXEC` estático. AArch64 acepta cuerpos hoja lineales
locales a página; ARM32 requiere EABI v5 y acepta hojas A32 con código y cave
dentro de páginas legibles/ejecutables validadas. Ambas rutas exigen
`single_threaded_initialization=True`: el llamador debe ejecutar la primera
invocación antes de que otros hilos ejecuten código en esas páginas. Unicorn
modela `mprotect` y comprueba la solicitud de sincronización de caché, pero no
reproduce el efecto de `cacheflush` ARM32 ni el comportamiento nativo del
kernel. Las 20 pruebas ELF focalizadas y el conjunto completo de SelfModifyingCode
(102 pasaron, 1 prueba de ejecución nativa Linux omitida en macOS) pasan en
Python 3.14.10 y 3.15.2 con `lief` instalado; Ruff, Black, mypy de los módulos
instrumentados, matriz y contratos también pasan. El revisor automatizado ahora
comprueba el estado de readiness de paridad aunque todas las celdas tengan
evidencia; su snapshot mantiene `no-human-signoff-required`. No se afirma
ejecución nativa del kernel, soporte Thumb, PIE/ELF dinámico ni soporte general
ARM. La matriz sube de 240/242 (99.17%) a 242/242 (100%) de las celdas no
oficiales con evidencia y deja cero `not-supported`; la paridad global sigue
abierta.

## Avance — 2026-12-07

`ImportObfuscation × ELF32 ARM/A32` añade un preview experimental para
ejecutables little-endian `ET_EXEC` con llamadas directas A32 a imports
`R_ARM_JUMP_SLOT` verificados y caves NOP guardadas en `.text`. Rechaza PIE,
caves reclamadas y layouts no compatibles; recupera y verifica escrituras
parciales y aborta si no puede restaurar. Unicorn intercepta el PLT, por lo que
no se afirma resolución dinámica real ni ejecución ARM nativa. Pasan 8 casos en
Python 3.14.10 y 3.15.2; 18 pruebas de regresión relacionadas pasan en ambas
versiones. La prueba positiva recarga el ELF guardado en Unicorn; el loader
rechaza segmentos `PT_LOAD` que comparten páginas con permisos diferentes. La
matriz sube de 239/242 (98.76%) a 240/242 (99.17%) celdas no
oficiales con evidencia y deja 2 `not-supported`.

## Avance — 2026-12-07

`CodeVirtualization × ELF64 AArch64` añade un preview experimental para
funciones hoja estáticas `ET_EXEC` con un prefijo acotado de instrucciones de
registro. Rechaza dynamic loading, relocations, unwind, caves reclamadas,
referencias y alias exactos o redondeados por página de `.text`. Unicorn
verifica estado virtualizado, retorno/fall-through, rollback y rechazos; no se
afirma ejecución nativa ARM64. Pasan 15 pruebas focalizadas en Python 3.14.10 y
3.15.2; Ruff, Black y mypy pasan. La matriz sube de 238/242 (98.35%) a 239/242
(98.76%) celdas no oficiales con evidencia y deja 3 `not-supported`.

## Avance — 2026-12-07

`PolymorphicEngine × ELF32 ARM/A32` y `× ELF64 AArch64` añaden previews
experimentales de sustitución por patrones únicamente. ARM32 usa un fixture
`ET_REL`; AArch64 compila `ET_EXEC` pero emula solo la función aislada. Unicorn
compara el estado modelado; no se afirma cobertura de loader ni ejecución ARM
nativa. Pasan dos pruebas focalizadas por celda en Python 3.14.10 y 3.15.2.
La matriz sube de 236/242 (97.52%) a 238/242 (98.35%) celdas no oficiales con
evidencia y deja 4 `not-supported`.

## Avance — 2026-12-07

`ImportObfuscation × ELF64 AArch64` añade un preview para llamadas directas a
imports `R_AARCH64_JUMP_SLOT` en ejecutables dinámicos `ET_EXEC`. Solo utiliza
caves NOP con salto guardián que no pertenecen a `e_entry`, símbolos ni
referencias entrantes. Solo tolera el rango de función anónima exacto que cubre
la guarda, el NOP run y el `RET` final; rechaza PIE y relocations no verificadas.
Unicorn intercepta PLT y compara argumentos y resultado, sin modelar un loader
ELF real ni la resolución dinámica. Pasan 7 pruebas en Python 3.14.10 y 3.15.2.
La matriz sube de 235/242 (97.11%) a 236/242 (97.52%) celdas no oficiales con
evidencia y deja 6 `not-supported`.

## Avance — 2026-12-07

`FunctionOutlining × ELF32 ARM/A32` añade un preview que mueve una función
hoja A32 completa, solo con instrucciones de registro y retorno `BX LR`, a una
caverna cero sin propietario. Rechaza layouts dinámicos, relocations, unwind,
alias por página, referencias y caves reclamadas por funciones, símbolos o el
entrypoint. Una función anónima `fcn.*` solo se trata como padding cuando el
rango completo es cero, no tiene referencias y no solapa símbolos/entrypoint.
Unicorn verifica registros, CPSR, retorno y pila sobre 80 combinaciones de
entradas/flags; rollback irrecuperable aborta el pipeline. Pasan 14 pruebas
FunctionOutlining ELF32/ELF64 en Python 3.14.10 y 3.15.2; Ruff pasa. La matriz
sube de 234/242 a 235/242 celdas no oficiales con evidencia (97.11%) y deja 7
`not-supported`. No se afirma ejecución ARM nativa; CI exact-main está
pendiente.

## Avance — 2026-12-07

`APIHashing × ELF32 ARM/A32` añade hashing acotado para llamadas directas a
imports con una relocación verificada `R_ARM_JUMP_SLOT` en ELF little-endian
`ET_EXEC`. Rechaza PIE, stubs/relocations no verificables y llamadas fuera del
perfil; restaura y verifica escrituras parciales y aborta si el rollback no es
recuperable. Unicorn intercepta el PLT para verificar argumentos, retorno y
marcador de hash; no modela la resolución del linker dinámico. Pasan 13 pruebas
APIHashing ELF32/ELF64/Mach-O ARM32 en Python 3.14.10 y 3.15.2; Ruff, Black,
mypy y el release contract pasan. La matriz sube de 233/242 a 234/242 celdas
no oficiales con evidencia (96.69%) y deja 8 `not-supported`. No se afirma
resolución dinámica ni ejecución ARM nativa; CI exact-main está pendiente.

## Avance — 2026-12-07

`CodeMobility × ELF32 ARM/A32` añade un preview experimental limitado a ELF
little-endian estático `ET_EXEC`: mueve un bloque terminal A32 de solo registros
a una cueva `.text` validada, y rechaza relocations, unwind, carga dinámica,
alias de páginas, funciones/símbolos/entrypoints reclamados y referencias
entrantes. También se hace fatal e irrecuperable un rollback parcial: el
pipeline propaga `MutationRollbackError` y no guarda el resultado. La prueba
Unicorn y los límites de rollback pasan junto con regresiones cercanas: 48
pruebas en Python 3.14.10 y 3.15.2; Ruff, Black y mypy pasan. La matriz sube de
232/242 a 233/242 celdas no oficiales con evidencia (96.28%) y deja 9
`not-supported`. No se afirma ejecución ARM nativa ni paridad general; CI
exact-main queda pendiente.

## Avance — 2026-12-07

Se añaden `ShortJumpPatching × ELF32 ARM/A32` y
`CodeVirtualization × ELF32 ARM/A32`, ambos con perfiles conservadores y
pruebas de equivalencia, rechazos y rollback bajo Unicorn. También se corrige
el puntero a bytecode de `CodeVirtualization × Mach-O ARM32/A32`: ahora usa el
runtime bias del segmento, y el test emula desde la entrada analizada en vez de
un offset fijo de fixture. Las tres suites pasan 20 pruebas en Python 3.14.10
y 3.15.2.
La matriz pasa de 230/242 (95.04%) a 232/242 (95.87%) y deja 10
combinaciones `not-supported`, todas en ELF ARM/AArch64. No se afirma
ejecución ARM nativa ni paridad general; CI exact-main queda pendiente.

## Avance — 2026-12-07

Se añaden seis previews ELF de alcance cerrado: `BlockReordering` y
`OpaquePredicates` para ELF32 ARM/A32; `CodeMobility`, `ShortJumpPatching`,
`FunctionOutlining` y `APIHashing` para ELF64 AArch64. Las pruebas usan fixtures
estáticos y Unicorn para comprobar estado emulado, límites de escritura y los
rechazos/rollback definidos; APIHashing intercepta la llamada en PLT y no
simula la resolución de símbolos de un loader dinámico. Pasan 25 pruebas
focalizadas en Python 3.14.10 y 3.15.2. La matriz sube de 224/242 (92.56%) a 230/242
(95.04%) y deja 12 combinaciones `not-supported`, todas en ELF ARM/AArch64.
No se afirma ejecución ARM nativa ni paridad general; CI exact-main queda
pendiente.

Se añaden tres previews ELF ARM: `DataFlowMutation` solo sustituye
registros muertos en hojas completas compuestas por MOV y `BX LR`, y
`ControlFlowFlattening` reemplaza runs NOP no referenciados de `.text` en
ejecutables `ET_EXEC` por ramas sobre instrucciones inalcanzables. Unicorn
verifica registros, flags, pila y retorno; se rechazan otros modos, ramas o
accesos a memoria fuera del perfil, y los objetos `ET_REL`. `OpaquePredicates`
para ELF64 AArch64 solo sustituye una secuencia comprobada de seis NOPs sin
relocations ni xrefs interiores en una entrada de bloque de `ET_EXEC`; se
valida equivalencia con Unicorn y rollback ante escritura parcial. Pasan 186
pruebas focalizadas en Python 3.14.10 y 3.15.2; Ruff 0.17.4,
Black, mypy, matriz, release contract y actionlint también pasan. La matriz pasa
de 221/242 (91.32%) a 224/242 (92.56%), con 18 combinaciones `not-supported`.
No se afirma ejecución ARM nativa ni paridad general. CI exact-main queda
pendiente.

## Avance — 2026-12-07

Se añaden dos previews ELF de rechazo cerrado: `BlockReordering × AArch64`
para funciones hoja completas en ELF64 `ET_EXEC` estático y
`AntiDisassembly × ARM32/A32` para pares verificados de NOPs en ELF32
`ET_EXEC`. Ambos validan cabeceras, relocations, unwind, alineación y mapeos
`PT_LOAD`; Unicorn comprueba estado y rollback, incluido un write parcial para
BlockReordering. Se rechazan Thumb y layouts no probados; no se afirma
ejecución nativa ARM. Las 442 pruebas focalizadas pasan en Python 3.14.10 y
3.15.2; Ruff, Black, mypy, actionlint, matriz y release contract pasan. La
matriz sube de 219/242 (90.50%) a 221/242 (91.32%) y deja 21
combinaciones `not-supported`, todas en ELF ARM/AArch64. CI exact-main queda
pendiente.

## Avance — 2026-12-07

Se integran tres previews ELF con pruebas de límites: `CodeVirtualization`
para funciones ELF32 i386 estáticas `MOV EAX, imm32; RET` que rechaza segmentos
que contengan alias exactos o redondeados por página de `.text`, valida `p_align` y rechaza valores no potencia de dos o incongruentes, `AntiDisassembly` para ELF64 AArch64 con un par verificado
de NOPs y rollback ante escritura parcial, validación fallida o excepción del validador, y `StackStrings`
para referencias literales A32 `r0`/`BL` sin relocations, solo si el callee se
decodifica completo y usa el LR entrante únicamente como destino directo de retorno (no puede leerlo como dato ni guardarlo); ELF EHABI/unwind y program headers `PT_ARM_EXIDX`/`PT_GNU_EH_FRAME` se
rechazan. Unicorn verifica la semántica y las rutas de rollback. Los tres casos
se exigen en los jobs diferenciales ELF y el agregador de evidencia. Pasan 263
pruebas focalizadas en Python 3.14.10 y 3.15.2, Ruff, Black, mypy, actionlint y
el contrato de matriz. La matriz sube de 216/242 (89.26%) a 219/242 (90.50%), con 23
combinaciones `not-supported`; esta evidencia acotada no cierra el gate global
`cross_platform_parity`. CI exact-main queda pendiente.

## Avance — 2026-12-07

`PatternSubstitution × ELF × ARM32/A32` añade una sustitución acotada de
`mov r4, #0` por `eor r4, r4, r4` solo en funciones A32 completas de 32 bits.
Rechaza `MOVS`, instrucciones con relocations y funciones cuya metadata no confirma A32. La fixture ELF32
little-endian se reabre con layout intacto; Unicorn compara registros, SP, LR y
NZCV para los 16 estados de flags. Pasan dos pruebas nuevas y dos regresiones
Mach-O ARM32; el gate diferencial ELF ARM32 exige ambos casos nuevos. No se
afirma ejecución nativa ARM32. Matriz: 216/242 (89.26%), 26 `not-supported`.

## Corrección de CI — 2026-12-07

Ruff 0.17.4 usado por CI activa `PLR0917` para helpers con parámetros
posicionales que ya estaban justificados mediante `PLR0913`; se añadieron las
supresiones explícitas. Black 26.10.1 también exigía alinear las expresiones
condicionales de SelfModifyingCode y mover una supresión junto a la definición.
No cambia el comportamiento. Ruff y Black pasan con las versiones del entorno
de CI; pasan 85 pruebas focalizadas de BlockReordering y SelfModifyingCode en
Python 3.14, la validación de support matrix y `git diff --check`.

## Avance — 2026-12-07

`CodeVirtualization × Mach-O × ARM32/A32` añade un preview emulado para
ejecutables estáticos ARMv7 `MH_EXECUTE` no-PIE y funciones completas
`MOV r0,#imm8; BX LR`. Rechaza load commands no probados, relocations, PIE,
funciones parciales, caves referenciados y segmentos con mapeo de archivo
solapado; valida el mapeo ejecutable/file-backed de `__text` y restaura
entry+cave ante errores de escritura o rechazo de
`MorphSession`. Unicorn compara el resultado y los registros/caller state con
cuatro estados NZCV. Pasan seis pruebas nuevas y 53 pruebas combinadas de
CodeVirtualization (A32, AArch64, ARMNT Thumb e IA-32) en Python 3.14; el CI
macOS ARM64 exige los casos positivos, rechazos y rollback. No se afirma
ejecución nativa, binding dyld ni soporte general ARM32. La matriz pasa de
214/242 (88.43%) a 215/242 (88.84%), con 27 `not-supported` y ningún gap activo
de CodeVirtualization en el alcance PE/Mach-O de esta release; exact-main CI
está pendiente.

## Avance — 2026-12-07

`CodeVirtualization × PE × AArch64` y `CodeVirtualization × Mach-O × AArch64`
añaden previews ejecutables con Unicorn para funciones hoja completas que
empiezan en la entrada y usan solo operaciones inmediatas W0 admitidas seguidas
de `RET X30`. PE32+ ARM64 exige Dynamic Base, relocalizaciones válidas sin
solapamiento con el código, y ausencia de firma y metadatos unwind; Mach-O
requiere PIE, código PC-relative seguro ante ASLR y ausencia de firma/unwind.
Ambos validan el cave ejecutable sin xrefs entrantes y revierten entry y cave
ante fallos de instalación o validación. La prueba compara resultado y estado
ABI/flags bajo Unicorn; no implica virtualización AArch64 general ni ejecución
nativa PE/macOS. Pasan 25 pruebas focalizadas en Python 3.14; el workflow CI
mantiene la validación del runtime Python 3.15 y exige casos de éxito, rechazo de xrefs y rollback
para ambos formatos. La matriz pasa de 212/242 (87.60%) a 214/242 (88.43%),
con 28 `not-supported` y un gap PE/Mach-O activo restante: Mach-O ARM.

## Avance — 2026-12-07

`SelfModifyingCode × Mach-O × ARM32 A32` añade un preview emulado acotado
para una fixture `MH_EXECUTE` con imports sintéticos de `mprotect` y
`sys_icache_invalidate`. Unicorn modela explícitamente ambas llamadas y valida
la transición RWX→RX, restauración del código, estado del llamador y rechazo
sin escrituras ante contratos no probados; una escritura inyectada también
revierte el archivo completo. No demuestra binding de dyld ni ejecución nativa
en macOS ARM32. Pasan 10 pruebas ARM32 nuevas y 28 pruebas de regresión Mach-O.
La evidencia suma una celda experimental: la matriz queda en 212/242 (87.60%),
con 30 `not-supported` y tres gaps activos de CodeVirtualization PE/Mach-O; no
cierra paridad general del pase ni demuestra binding de dyld o ejecución nativa.

## Avance — 2026-12-07

`CodeVirtualization × PE × ARM` añade un preview Thumb emulado para la función
completa `MOVS r0,#imm8; NOP; BX LR` en imágenes PE ARMNT de base fija. La
integración prueba loader sin relocations, cave `.text` ejecutable/file-backed
sin xrefs y sin referencias en los bytes reemplazados. Mantiene RVA para
lecturas, escrituras y branches, y VA runtime (incluido el bit Thumb) para los
literales. Casos parciales, relocatables, xrefs entrantes y rechazos del
validador revierten entry y cave; Unicorn compara el comportamiento. No afirma
ejecución nativa Windows ARM32. Pasan 33 pruebas ARMNT e IA-32, Ruff y mypy.
La matriz pasa a 211/242 (87.19%) con 31 `not-supported` y 4 gaps activos.

## Avance — 2026-12-07

`CodeVirtualization × PE × x86` y `CodeVirtualization × Mach-O × x86` añaden
previews IA-32 emulados para funciones completas de un bloque con
`MOV EAX, imm32` y `RET`, en imágenes PE32 fixed-base y Mach-O i386 no-PIE. El pass
público verifica caves ejecutables sin xrefs, metadatos de loader, instalación
y rollback transaccional. Unicorn cubre resultado, flags, stack y fallos; no se
afirma ejecución nativa ni virtualización general x86. Las pruebas focalizadas
pasan 17/17; Ruff y mypy pasan. La matriz registra 210/242 celdas no oficiales
con evidencia (86.78%) y deja 5 gaps activos PE/Mach-O.

## Avance — 2026-12-07

`SelfModifyingCode × Mach-O × ARM64` añade un preview emulado para funciones
ARM64 file-backed y locales a una página de `__TEXT,__text`, con imports
verificados de `mprotect` y `sys_icache_invalidate`. Unicorn modela ambas ABI y
ejecuta la imagen PIE con y sin ASLR slide; comprueba el resultado, registros,
vectores, pila, permisos y restauración del código. El rollback también cubre
excepciones de escritura y el parser rechaza secciones fuera del tramo file-backed
de su segmento. No demuestra binding de dyld ni ejecución macOS nativa. La
matriz pasa a 208/242 celdas no oficiales con evidencia y deja 7 gaps
PE/Mach-O; la paridad global continúa abierta.

## Corrección de portabilidad — 2026-12-07

Las operaciones PE ARMNT ya no dependen de que radare2 entregue direcciones
como RVA o VA absoluta: BlockReordering normaliza la dirección de función para
comprobar que el código está respaldado por bytes, StackStrings evita sumar dos
veces la base de imagen y las pruebas usan la convención correcta para Unicorn
y para cada backend de radare2. La suite ARMNT completa pasa: 67 pruebas en
macOS (radare2 6.2.6); los casos corregidos pasan también en Linux (radare2
6.2.2). No amplía el soporte de mutaciones ni afirma ejecución ARMNT nativa.

## Avance — 2026-12-07

`CodeVirtualization × Mach-O × x86-64` añade un preview emulado para
`MH_EXECUTE` fijo sin PIE, code signature, relocations ni unwind sections.
Exige una cave NOP ejecutable y file-backed en `__text`, posterior a `RET` y sin
xrefs entrantes. Unicorn compara EAX, registros callee-saved, RSP/alineación y
return slot; pruebas adicionales limitan los bytes escritos, validan rollback
y rechazan PIE o load commands truncados. No se afirma ejecución nativa Mach-O.
La matriz pasa a 207/242 evidencias no oficiales (85.54%), 35
`not-supported` y 8 gaps activos PE/Mach-O.

## Avance — 2026-12-07

`CodeVirtualization × PE32+ × x86-64` ahora admite un preview emulado para
imágenes fijas sin relocations ni unwind metadata. Solo virtualiza un run
straight-line al inicio de una función no-entry, con cave `.text` ejecutable,
file-backed y sin referencias entrantes; los casos no probados se rechazan sin
mutaciones. Unicorn compara el resultado 42 antes/después, y los rechazos
comprueban metadata del loader y xrefs. Se añade al smoke multiplataforma. La
matriz pasa a 206/242 evidencias no oficiales (85.12%), 36 `not-supported` y 9
gaps activos PE/Mach-O.

## Corrección de portabilidad — 2026-12-07

`BinaryWriter` ahora resuelve escrituras PE tanto si radare2 informa RVA como
VA absoluta, en PE32 y PE32+, y rechaza mappings ambiguos o fuera del archivo.
Esto corrige divergencias reproducibles entre radare2 6.2.2 (Linux) y 6.2.6
(macOS). Las 10 pruebas del writer y del preview PE ARMNT pasan localmente;
también pasaron en Docker Linux con el entorno del CI. El CI de `main` está en
curso.

## Avance — 2026-12-07

`ShortJumpPatching × Mach-O × ARM32 Thumb` añade una vista previa acotada a
objetos little-endian `MH_OBJECT`, funciones marcadas Thumb en
`__TEXT,__text`, sin relocations, y ramas condicionales con dos halfwords NOP
verificados. Pruebas negativas cubren comandos Mach-O truncados, entradas ARM
mezcladas, símbolos fuera de sección, relocations y espacio inseguro. Unicorn
compara GPR, CPSR, SP, LR, PC y pila en 48 estados; no afirma ejecución nativa.

`SelfModifyingCode × Mach-O × i386` añade una vista previa emulada para un
ejecutable fijo no-PIE con stub `_mprotect` verificado. Unicorn modela la ABI
cdecl, el cambio RWX→RX y la restauración del código, comparando resultado,
registros, pila y flags; imágenes no probadas se rechazan sin escrituras. No
afirma dyld ni ejecución nativa. La matriz queda en 205/242 celdas no oficiales
con evidencia, 37 `not-supported`, y 10 pendientes PE/Mach-O; paridad global
sigue abierta.

## Avance — 2026-12-07

`APIHashing × Mach-O × ARM32 A32` añade despacho acotado entre dos imports
verificados. Cada llamada carga su hash en `r12`; un dispatcher compara contra
los hashes conocidos y salta al stub correspondiente. Unicorn demuestra que
`puts` y `write` eligen destinos distintos, preservan argumentos, LR, `r4`, SP
y retorno; un hash desconocido termina en UDF. La prueba rechaza una cave sin
guarda y `MH_OBJECT` sin mutar el archivo. No resuelve exports dinámicamente ni
demuestra dyld o ejecución nativa. Matriz: 203/242 evidencias, 39
`not-supported`, 10 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`ImportTableObfuscation × Mach-O × ARM32 A32` redirige el `BL` de una fixture
`MH_EXECUTE` sintética por un trampoline A32 en una cave NOP protegida y desde
allí al stub original `puts`. Unicorn modela el puntero lazy; la prueba limita
las escrituras al `BL` y a la cave y rechaza caves sin guarda y `MH_OBJECT` sin
mutaciones. No demuestra dyld ni ejecución nativa. Matriz: 202/242 evidencias,
40 `not-supported`, 11 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`SelfModifyingCode × PE32+ × ARM64` añade XOR de un cuerpo leaf register-only
y page-local con stub position-independent. La fixture conserva DynamicBase y
relocations de imagen; Unicorn confirma ejecución equivalente en base preferida
y reubicada, estado X0–X30/Q0–Q31/SP/NZCV/FPCR/FPSR, restauración RX y
`FlushInstructionCache`. Exige imports verificados de Kernel32 y rechaza sin
escrituras cuando falta uno. No afirma ejecución Windows ARM64 nativa. Matriz:
201/242 evidencias, 41 `not-supported`, 12 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`PolymorphicEngine × Mach-O × ARM32 A32` habilita solo el perfil
`PatternSubstitution` sobre un objeto `MH_OBJECT` fijado por SHA. La prueba
verifica el cambio MOV→EOR, layout y bytes, y compara GPR, SP, LR, CPSR, PC y
pila bajo Unicorn en 16 estados; MOVS que altera flags se rechaza sin escrituras.
No prueba el perfil multietapa ni ejecución nativa. Matriz: 200/242 evidencias,
42 `not-supported`, 13 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`ImportTableObfuscation × PE × ARMNT Thumb` redirige solo `BL` Thumb-2 a una
cave `.text` NOP protegida por rama y desde allí al thunk original verificado
`MOVW IP; MOVT IP; LDR PC,[IP]`. Se exigen ausencia de relocations/xrefs en el
tramo, y rollback si falla cualquier escritura. Unicorn comprueba GPR, SP, LR,
CPSR, PC y pila en 32 casos; no se afirma ejecución Windows ARM32 nativa. La
matriz queda en 199/242 evidencias, 43 `not-supported` y 14 celdas PE/Mach-O
pendientes.

## Corrección de evidencia — 2026-12-07

Se añadió la fixture fuente/objeto de xref externo que consume la prueba negativa
de BlockReordering Mach-O ARM32. El test completo pasa ahora con los dos
artefactos versionados, y el README especifica el rechazo que comprueba.

## Avance — 2026-12-07

`BlockReordering × Mach-O × ARM32 A32` reordena CFG A32 cerrados de 3–50
bloques en objetos little-endian `MH_OBJECT`, con instrucciones register-only,
sin relocations/unwind/xrefs externos y ramas A32 reemitidas usando PC+8.
Unicorn compara GPR, SP, LR, PC, CPSR y memoria en 25 pares valor/flags; los
casos fuera del subconjunto se rechazan sin mutación. Matriz: 198/242 evidencias,
44 `not-supported` y 15 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`ControlFlowFlattening × Mach-O × ARM32 A32` sustituye solo runs A32 de NOP
exactos por una rama sobre instrucciones muertas, en objetos `MH_OBJECT` little-endian
sin relocations ni referencias interiores. Unicorn compara estado emulado en 64
combinaciones; el tamaño del archivo no cambia. Sin claim de ejecución nativa.
El smoke de CI también queda reparado para ejecutar FunctionOutlining y
CodeMobility ARM32 como argumentos reales de pytest. Matriz: 197/242 evidencias,
45 `not-supported` y 16 celdas PE/Mach-O pendientes.

## Avance — 2026-12-07

`FunctionOutlining × Mach-O × ARM32 A32` mueve bloques A32 completos y
register-only, terminados en `bx lr`, dentro de objetos `MH_OBJECT` little-endian
sin relocations ni unwind. La fixture compara GPR, SP, LR, CPSR, PC y pila en 64
combinaciones bajo Unicorn; rechaza caves referenciadas sin escrituras. No afirma
ejecución nativa. La matriz queda en 196/242 evidencias no oficiales, 46
`not-supported` y 17 celdas PE/Mach-O pendientes.

## Auditoría documental — 2026-12-07

La lista activa PE/Mach-O contiene 18 celdas `not-supported`. El contador
automático de 16 `total_parity_blockers` mide gaps por target, formato y
arquitectura, por lo que no equivale al número de celdas pendientes. Se corrigió
el ledger activo para distinguir ambas cifras.

## Avance — 2026-12-07

`ImportTableObfuscation × Mach-O × i386` añade un preview emulado para un
`CALL rel32` a un import confirmado y una cave NOP protegida por salto de
guardia. La fixture `MH_EXECUTE` sintética registra metadata que reconoce
radare2; Unicorn modela el puntero lazy. El rechazo de una cave no protegida no
escribe bytes. No demuestra binding de dyld ni ejecución nativa. Se añade a CI y
a la matriz: 195/242 evidencias no oficiales, 47 `not-supported`, 17 celdas
de paridad pendientes.

## Avance — 2026-12-07

`CodeMobility × Mach-O × ARM32 A32` mueve un bloque terminal de instrucciones
register-only a una cave NOP en `__text`, solo en objetos `MH_OBJECT` little-endian.
Rechaza relocations, unwind y referencias interiores. Unicorn compara GPR, SP,
LR, CPSR y PC en 16 entradas; no se afirma ejecución nativa. Se añade el caso a
CI y a la matriz: 194/242 evidencias no oficiales, 48 `not-supported` y 18
celdas de paridad pendientes.

## Avance — 2026-12-07

`PolymorphicEngine × PE × ARMNT Thumb` añade soporte experimental limitado al
perfil `PatternSubstitution`. La prueba verifica el cambio real, el estado ARM
emulado en cuatro combinaciones de flags y el rechazo de patrones que modifican
flags. No valida el perfil multietapa predeterminado ni ejecución Windows ARM32.
Se incorpora el caso a CI, al contrato de matriz y a la documentación; la matriz
queda en 193/242 evidencias no oficiales, 49 `not-supported` y 19 celdas de
paridad pendientes.

## Avance — 2026-12-07

`CodeMobility × PE × ARMNT Thumb` añade un preview que mueve un bloque terminal
register-only de 16 bits terminado en `bx lr` a una cave NOP sin referencias
dentro de `.text`. Requiere PE32 ARMNT sin relocations, unwind ni atributo DLL;
rechaza código PC-relative y ramas fuera de rango. Unicorn compara GPR, SP, LR,
PC, CPSR y pila en 64 estados. No se afirma ejecución Windows ARM32. Pasan 4
pruebas nuevas, 8 regresiones, Ruff, Black, mypy y diff-check. La matriz sube de
191/242 a 192/242 y deja 50 `not-supported`, 20 en paridad.

## Avance — 2026-12-07

`APIHashing × Mach-O × i386` añade un preview emulado para llamadas directas
`CALL rel32` a un import reconocido y una cave ejecutable alcanzable. La fixture
`MH_EXECUTE` sintética incluye metadata de import detectada por radare2; Unicorn
modela el destino del puntero lazy y compara registros, flags, pila y retorno.
Una referencia `JMP` se rechaza sin escrituras. No demuestra binding de dyld ni
ejecución nativa i386. Pasan 2 pruebas, Ruff, Black, mypy y diff-check. La
matriz sube de 190/242 a 191/242 y deja 51 `not-supported`, 21 en paridad.

## Avance — 2026-12-07

`FunctionOutlining × PE × ARMNT Thumb` añade un preview que mueve solo una
instrucción `MOVS` inmediata a una cave cero sin referencias, usando ramas
Thumb cortas. Rechaza relocations, unwind, instrucciones no compatibles y
caves referenciadas. Unicorn compara GPR, SP, LR, PC, CPSR y pila en 64 estados
de entrada/flags; no se afirma ejecución Windows ARM32. Pasan 2 pruebas nuevas,
Ruff, Black, mypy y diff-check. La matriz sube de 189/242 a 190/242 y deja 52
`not-supported`, 22 en paridad.

## Avance — 2026-12-07

`SelfModifyingCode × Mach-O × x86-64` añade soporte experimental emulado para
ejecutables fijos no-PIE con stub importado `mprotect`. La fixture comprueba la
misma salida y estado GPR/XMM tras cifrado, descifrado y ejecución; Unicorn
modela la llamada.
Imágenes PIE o sin import verificado se rechazan sin escrituras. No se afirma
ejecución nativa macOS. Pasan 3 pruebas nuevas, 7 regresiones, Ruff, Black,
mypy y diff-check. La matriz sube de 188/242 a 189/242 y deja 53
`not-supported`, 23 en paridad.

## Avance — 2026-12-07

`PolymorphicEngine × PE × AArch64` añade soporte experimental limitado al perfil
`PatternSubstitution`: la fixture PE32+ aplica un cambio real de cuatro bytes y
reabre la imagen. Unicorn compara GPR, SP, NZCV, PC y pila en cuatro entradas;
el patrón no compatible se rechaza sin escrituras. No valida el perfil
multietapa predeterminado ni ejecución Windows nativa. Pasan 2 pruebas nuevas,
Ruff, Black, mypy y diff-check. La matriz sube de 187/242 a 188/242 celdas
evidenciadas y deja 54 `not-supported`, 24 en paridad.

## Avance — 2026-12-07

`ImportTableObfuscation × PE × AArch64` añade soporte experimental emulado para
un `BL` directo con thunk `ADRP`/`LDR`/`BR` verificado y cave NOP de `.text`
protegida por rama. Unicorn compara estado entero/vectorial, FP, flags, pila y
PC en 64 combinaciones; una cave sin guard se rechaza sin escrituras. El thunk
original sigue resolviendo la API: no se oculta el nombre ni se afirma ejecución
nativa Windows ARM64. Pasan 2 pruebas nuevas, 7 regresiones, Ruff, Black, mypy y
diff-check. La matriz sube de 186/242 a 187/242 y deja 55 `not-supported`, 25
en paridad.

## Avance — 2026-12-07

`FunctionOutlining × Mach-O × AArch64` añade soporte experimental limitado a
objetos `MH_OBJECT`: mueve un prefijo register-only a una cave cero ejecutable
en `__text`. Rechaza relocations, unwind y referencias entrantes; Unicorn
compara registros generales/vectoriales, FP, flags, pila y PC en 112
combinaciones. Pasan 4 pruebas nuevas y 5 regresiones, Ruff, Black, mypy y
diff-check. Sin LIEF, el objeto se rechaza; no se afirma ejecución nativa Mach-O.
La matriz sube de 185/242 a 186/242 y deja 56 `not-supported`, 26 en paridad.

## Avance — 2026-12-07

`CodeMobility × Mach-O × AArch64` añade soporte experimental para objetos
`MH_OBJECT`: mueve un bloque terminal register-only de 12 bytes a una cave cero
en `__text`. Rechaza relocations, unwind y xrefs entrantes; Unicorn compara
registros enteros/vectoriales, FP, flags, pila y PC en 20 combinaciones. Pasan
3 pruebas nuevas y 5 regresiones, Ruff, Black, mypy y diff-check; no se afirma
ejecución nativa Mach-O. La matriz sube de 184/242 a 185/242 y deja 57
`not-supported`, 27 en paridad.

## Avance — 2026-12-07

`AntiDisassembly × PE × ARMNT Thumb` añade un preview acotado a la fixture PE32
ARMNT: dos NOP exactos se reemplazan por una rama sobre un `BX LR` inalcanzable.
Unicorn compara registros, pila, flags y retorno en 64 combinaciones de entrada
y flags; bytes incompatibles y referencias al decoy se rechazan sin modificar
la imagen. Pasan 3 pruebas nuevas y 12 regresiones AntiDisassembly, Ruff, Black,
mypy y diff-check; no se afirma ejecución Windows ARM nativa. La matriz sube de
183/242 a 184/242 y deja 58 `not-supported`, 28 en paridad.

## Avance — 2026-12-07

`AntiDisassembly × Mach-O × ARM32 A32` añade soporte experimental limitado a
objetos MH_OBJECT ARMv7 little-endian en `__text`. Dos NOP exactos se reemplazan
por una rama sobre un `BX LR` inalcanzable. La fixture compara GPR, SP, LR,
CPSR y PC bajo Unicorn, y rechaza bytes distintos, xrefs entrantes y ejecutables
sin mutar. Pasan 4 pruebas nuevas, 29 regresiones, Ruff, Black, mypy y
diff-check; no se afirma ejecución ARM nativa. La matriz sube de 182/242 a
183/242 y deja 59 `not-supported`, 29 en paridad.

## Avance — 2026-12-07

`APIHashing × PE × AArch64` añade soporte experimental emulado para llamadas
directas `BL` a imports cuyo thunk ARM64 y cave `.text` están verificados. El
fixture PE32+ real compara registros, vectores, SP, PC, NZCV y estado FP para
64 entradas/flags y rechaza caves sin guard sin escrituras. El stub conserva
el identificador hash actual, pero el thunk original resuelve la API; no oculta
el nombre ni demuestra Windows ARM64 nativo. Pasan 17 pruebas relacionadas,
Ruff, Black, mypy y diff-check. La matriz sube de 181/242 a 182/242 y deja 60
`not-supported`, 30 en paridad.

## Avance — 2026-12-07

`SelfModifyingCode × PE × ARMNT Thumb` añade un preview emulado para PE32 fijos
sin relocations y con IAT `VirtualProtect` verificado. El stub cifra/descifra
una hoja Thumb, restaura bytes originales y protección RX, y conserva registros,
pila y CPSR comparado con ejecución original bajo Unicorn. El hook modela dos
llamadas exitosas a `VirtualProtect`; no se afirma ejecución Windows ARM32
nativa. Pasan 25 pruebas nuevas y 93 regresiones (1 omitida), Black, Ruff y
mypy. La matriz sube de 180/242 a 181/242 y deja 61 `not-supported`, 31 en
paridad.

## Avance — 2026-12-07

`PolymorphicEngine × Mach-O × AArch64` añade soporte experimental para un
perfil que activa solo `PatternSubstitution`; no valida el perfil multi-stage
predeterminado. La prueba fija la imagen y seed, exige mutación real dentro de
`__text`, reabre Mach-O y compara registros, SP, NZCV, PC y stack bajo Unicorn.
También verifica rechazo byte-invariante de una sustitución no admitida. Pasan
56 pruebas y se omiten 2 por plataforma; Ruff, Black, mypy y diff-check pasan.
La matriz sube de 179/242 a 180/242 y deja 62 `not-supported`, 32 en paridad.

## Avance — 2026-12-07

`AntiDisassembly × PE × AArch64` añade soporte experimental limitado a
PE32+ little-endian. Reemplaza dos NOP exactos de `.text` ejecutable por una
rama sobre un `RET` inalcanzable y rechaza bytes incompatibles y xrefs al decoy
sin mutar. La fixture compara GPR, SP, LR, PC, NZCV y stack en 64 combinaciones.
Pasan 3 pruebas nuevas y 25 regresiones, Ruff, Black, mypy y diff-check; clang
y lld-link reproducen la fixture. No se afirma ejecución Windows ARM64 nativa.
La matriz sube de 178/242 a 179/242 y deja 63 `not-supported`, 33 en paridad.

## Avance — 2026-12-07

`BlockReordering × PE × ARMNT Thumb` añade un preview emulado para CFGs
contiguos de hasta 256 bytes, ramas Thumb internas de 16 bits verificadas e
instrucciones register-only. Rechaza relocations, unwind, operaciones PC-relative
y máquinas distintas sin modificar bytes. Unicorn compara registros, flags,
pila y memoria para cuatro entradas y 16 estados de flags. Pasan 3 pruebas
nuevas, 17 regresiones (2 omitidas), Ruff, Black, mypy y diff-check; no se
afirma ejecución nativa ARM32. La matriz sube de 177/242 a 178/242 y deja 64
`not-supported`, 34 de paridad.

## Avance — 2026-12-07

`ImportTableObfuscation × Mach-O × AArch64` añade un preview nativo acotado a
llamadas `BL` verificadas y caves `__text` de cuatro bytes que una rama
adyacente salta. La fixture compara stdout, stderr y código de salida del
binario firmado antes/después; un guard inválido se rechaza sin cambios. Pasan
3 pruebas nuevas y 2 regresiones, Ruff, Black, mypy y diff-check. No se afirma
reescritura general de imports. La matriz sube de 176/242 a 177/242 y deja 65
`not-supported`, 35 en paridad.

## Avance — 2026-12-07

`FunctionOutlining × PE × AArch64` añade soporte experimental limitado a
PE32+ little-endian sin relocations ni unwind. Solo acepta funciones
register-only cuyo bloque se puede mover a una cave de bytes cero en `.text`
con rama `B` dentro de rango. Rechaza referencias entrantes al interior y
conserva los bytes ante incompatibilidades. Unicorn compara el estado completo
en 112 entradas/flags; pasan 4 pruebas nuevas y 12 regresiones, con 1 omitida
por plataforma. Ruff y mypy pasan. No se afirma ejecución ARM64 nativa. La
matriz sube de 175/242 a 176/242 y deja 66 `not-supported`, 36 en paridad.

## Avance — 2026-12-07

`APIHashing × PE × ARMNT Thumb` añade un preview emulado para llamadas directas
`BL` con thunk de import verificado. Solo parchea la llamada y una cave `.text`
no referenciada y protegida por rama, conservando el salto al thunk original.
Unicorn compara GPR, SP, LR y CPSR; si la protección de la cave no puede
probarse, el binario permanece intacto. Pasan 2 pruebas nuevas y 13 regresiones
de APIHashing, Ruff, Black y mypy. No se afirma resolución de nombres oculta ni
ejecución ARM32 nativa. La matriz sube de 174/242 a 175/242 y deja 67 celdas
`not-supported`, 37 dentro de la paridad activa.

## Avance — 2026-12-07

`ShortJumpPatching × PE × ARMNT Thumb` añade un preview que amplía únicamente
ramas condicionales Thumb de 16 bits, EQ–LE, cuando el target decodificado
coincide, no hay relocation y existe slack NOP adyacente sin xrefs. El fixture
compara registros y CPSR para tres entradas y 16 estados NZCV; prueba rechazos
por máquina, target, relocation, rango y slack sin cambios de bytes. Pasan 4
pruebas nuevas y 54 del conjunto de regresión; Ruff, formato y mypy pasan. No
se afirma ejecución Windows ARM32 nativa. La matriz sube de 173/242 a 174/242
y deja 68 `not-supported`, 38 en la paridad activa.

## Avance — 2026-12-07

`AntiDisassembly × Mach-O × AArch64` añade soporte experimental limitado a
`MH_OBJECT` little-endian. En una función se sustituyen dos NOP exactos por
`B +8; RET`, cuya instrucción `RET` queda inalcanzable. La fixture compara el
estado completo bajo Unicorn y verifica que bytes incompatibles y xrefs al
decoy se rechazan sin mutar. Pasan 3 pruebas nuevas; no se afirma soporte de
ejecutables Mach-O ni ejecución nativa. La matriz sube de 172/242 a 173/242 y
deja 69 celdas `not-supported`, 39 dentro de la paridad activa.

## Avance — 2026-12-07

`CodeMobility × PE × AArch64` añade un preview emulado para mover un único
bloque terminal register-only de 4–256 bytes dentro de `.text` respaldado por
el archivo. Rechaza relocations, unwind, instrucciones no admitidas y xrefs
entrantes interiores; no cambia el layout ni afirma ejecución Windows ARM64
nativa. La fixture compara el estado completo bajo Unicorn en 112 entradas y
estados de flags y prueba tres rechazos byte-invariantes. Pasan 4 pruebas
focalizadas, 7 regresiones existentes, Ruff y mypy; la CI exact-main queda
pendiente. La matriz sube de 171/242 a 172/242 y deja 70 celdas
`not-supported`, 40 de ellas dentro de la paridad activa.

## Avance — 2026-12-07

`ControlFlowFlattening × PE × ARMNT Thumb` añade una celda experimental que
sustituye solo runs NOP exactos, no referenciados y en `.text` ejecutable por
una rama corta sobre instrucciones MOV que preservan flags. La fixture PE32
compara R0–R12, SP, LR, CPSR y PC para cuatro entradas y los 16 estados NZCV;
un prefijo incompatible permanece intacto. Pasan dos pruebas focalizadas,
Ruff, formato y `git diff --check`; no se afirma ejecución ARM nativa. La
matriz sube de 170/242 a 171/242 celdas no oficiales con evidencia y deja 71
`not-supported`; la paridad activa baja de 42 a 41. CI exact-main queda
pendiente del push.

## Avance — 2026-12-07

`BlockReordering × Mach-O × AArch64` añade soporte experimental solo para
`MH_OBJECT`: hojas contiguas de hasta 256 bytes, ramas directas internas y sin
relocations, unwind ni xrefs externos. El fixture reordena cuatro bloques y
compara registros generales/vectoriales, SP, PC, NZCV, estado FP y memoria
bajo Unicorn; los cinco casos incompatibles permanecen byte-invariantes.
`aflj` no descubre la función del objeto, así que el test selecciona su símbolo
exportado y deja CFG/xrefs al análisis real de radare2. La suite combinada pasa
53 pruebas y omite 2; clang reproduce las fixtures; Ruff, Black y
`git diff --check` pasan. No se afirma soporte de ejecutables Mach-O ni ejecución
nativa. La matriz sube de 169/242 a 170/242 y deja 72 `not-supported`; la
paridad activa baja de 43 a 42. CI exact-main queda pendiente del push.

## Avance — 2026-12-07

`OpaquePredicates × PE × ARMNT Thumb` añade una celda experimental limitada a
PE32 little-endian, con tres NOP de 16 bits en una entrada de bloque `.text`.
Los reemplaza por ramas BEQ/BNE complementarias y un MOV inalcanzable que no
cambia flags; rechaza prefijos incompatibles, relocaciones y xrefs interiores
sin modificar bytes. Unicorn compara R0–R12, SP, LR, CPSR y PC para cuatro
entradas y las 16 combinaciones NZCV. Pasan 4 pruebas nuevas y 11 de regresión,
Ruff, formato y `git diff --check`; no se afirma ejecución ARM nativa. La
matriz sube de 168/242 a 169/242 celdas no oficiales con evidencia y deja 73
`not-supported`; la paridad activa baja de 44 a 43. CI exact-main queda
pendiente del push.

## Avance — 2026-12-07

`ShortJumpPatching × Mach-O × AArch64` añade evidencia experimental limitada a
MACH064 little-endian: amplía `CBZ/CBNZ/TBZ/TBNZ` con target coincidente,
sin relocación y con NOP inmediato como espacio. La fixture compara todos los
registros, SP, NZCV, PC y stack bajo Unicorn para cuatro formas y cinco rutas;
verifica rechazo byte-invariante sin espacio. Pasan 3 pruebas focalizadas en
Python 3.14; Ruff, Black y `git diff --check` pasan. No se afirma ejecución
nativa Apple Silicon. La matriz sube de 167/242 a 168/242 celdas no oficiales
con evidencia y deja 74 `not-supported`; la paridad activa baja de 45 a 44.
CI exact-main queda pendiente del push.

## Avance — 2026-12-07

`StackStrings × Mach-O × ARM32 A32` añade una celda experimental limitada a
imágenes ARMv7 little-endian `MH_PRELOAD` fijas, sin relocaciones ni comandos
de enlace dinámico. Requiere una referencia literal `LDR r0` seguida de `BL`,
callee con hasta cuatro argumentos de registro y pila alineada; acepta solo
`XOR_SINGLE` y `ADD_SHIFT`. La fixture fijada compara retorno, SP, `r4` y CPSR
bajo Unicorn y rechaza `MH_OBJECT`, `MH_EXECUTE`, relocaciones, PLAIN y
`XOR_ROLLING` sin cambios. Pasan 61 pruebas StackStrings, Ruff, mypy y
`git diff --check`; no se afirma ejecución ARM nativa. La matriz sube de
166/242 a 167/242 y deja 75 `not-supported`.

## Avance — 2026-12-07

`BlockReordering × PE32+ × AArch64` añade soporte preview para funciones leaf
contiguas de hasta 256 bytes, sin relocaciones ni unwind, con instrucciones
register-only y ramas directas `B`/`B.cond` dentro de rango. La fixture compara
registros generales/vectoriales, flags, estado FP y memoria para cinco inputs
bajo Unicorn, verifica integridad PE y rechaza `ADRP` sin mutar. Pasan dos
pruebas nuevas; el grupo de regresión pasa 50 y omite 2 por plataforma. La
matriz sube de 165/242 a 166/242 y deja 76 `not-supported`; no se afirma
ejecución nativa Windows ARM64.

## Avance — 2026-12-07

`APIHashing × Mach-O × AArch64` añade soporte experimental para llamadas
`BL` a imports reales, con stubs en sleds NOP no referenciados de `__text`
precedidos por rama y terminados en `RET`. La prueba nativa de Apple Silicon
comprueba `malloc`/`free`, salida, código de retorno, cambios solo en `__text`
y firma ad hoc; el rechazo de un `B` donde se requiere `BL` conserva el fichero
sin cambios. El identificador se carga en `w16` antes de llamar al import
original: no se oculta el nombre ni se implementa resolución en runtime por
hash. Pasan dos pruebas nativas focalizadas; la matriz sube de 164/242 a
165/242 y deja 77 `not-supported`.

## Avance — 2026-12-06

`DataFlowMutation × Mach-O × ARM32 (A32)` añade una celda experimental para
hojas ARMv7 little-endian con MOV entre registros y un único `bx lr` final.
La fixture de objeto verifica la sustitución, observables ABI y rechazo de
ramas, memoria y formatos no compatibles bajo Unicorn. No se afirma ejecución
ARM nativa. Pasan 32 pruebas focalizadas; la matriz sube de 163/242 a 164/242
celdas no oficiales con evidencia y deja 78 `not-supported`.

## Avance — 2026-12-06

`StackStrings × PE × ARMNT Thumb` añade un preview que acepta una referencia
literal directa única en `r0` seguida de `BL`, y solo `XOR_SINGLE` o
`ADD_SHIFT`. La fixture PE ARMNT fijada comprueba la eliminación del literal,
la alineación de pila y el resultado bajo Unicorn; rechaza otras codificaciones
y callers desalineados sin escrituras. No se afirma ejecución Windows ARM32
nativa. Pasan las tres pruebas de integración nuevas y 18 pruebas focalizadas
de StackStrings; la matriz sube de 162/242 a 163/242 y deja 79
`not-supported`.

## Avance — 2026-12-06

`OpaquePredicates × Mach-O × ARM32 (A32)` añade una celda experimental que
solo acepta tres NOP A32 alineados al inicio de un bloque ejecutable
`__text`. Ramas BEQ/BNE complementarias convergen después de un MOV
inalcanzable. La fixture compara GPR, CPSR, SP, LR y retorno para cuatro
valores R0 y 16 estados NZCV, y rechaza el patrón no soportado sin cambios.
Pasan 3 pruebas nuevas; no se afirma ejecución ARM nativa. La matriz sube
de 161/242 a 162/242 celdas no oficiales con evidencia y deja 80
`not-supported`.

## Avance — 2026-12-06

`ShortJumpPatching × PE32+ × AArch64` añade soporte experimental para
`CBZ/CBNZ/TBZ/TBNZ` solo cuando el target codificado coincide, no hay
relocación y existe un NOP AArch64 contiguo en `.text`. La fixture verifica
las cuatro condiciones, estado completo de GPR/SP/NZCV, límites de
escritura y rechazo sin espacio bajo Unicorn. Pasan 47 pruebas focalizadas;
CI Windows ejecuta esta emulación. No se afirma ejecución ARM64 nativa.
La matriz sube de 160/242 a 161/242 celdas no oficiales con evidencia y
deja 81 `not-supported`.

## Avance — 2026-12-06

`DataFlowMutation × PE × ARMNT Thumb` suma una celda experimental limitada
a hojas formadas por `MOV` de 16 bits entre registros bajos y `bx lr`. El
gate valida la máquina ARMNT; rama, memoria, otras instrucciones y máquinas
se rechazan. La fixture demuestra mutación real y preservación de ABI/flags
bajo Unicorn. CI Linux y el smoke PE exigen la evidencia; no se afirma
ejecución Windows ARM32 nativa. También se ajusta a `-O2` la fixture Mach-O
ARM64 para que genere la forma register-only que el pase declara soportar.
Pasan 5 pruebas directas de la celda y 23 de su scope ampliado; la matriz
sube de 159/242 a 160/242 celdas no oficiales con evidencia y deja 82
`not-supported`.

## Avance — 2026-12-06

`PatternSubstitution × Mach-O × ARM32` añade una celda experimental A32: solo
reescribe `MOV r0-r12,#0` incondicional y sin `S` como `EOR Rd,Rd,Rd`. La
fixture fija compara los 16 estados NZCV, registros, SP, LR, retorno y
límites de escritura bajo Unicorn; `MOVS` se rechaza sin cambios. CI Linux
ejecuta el smoke emulado; no se afirma ejecución ARM nativa. La matriz sube
de 158/242 a 159/242 celdas no oficiales con evidencia y deja 83
`not-supported`. Pasaron 26 pruebas focalizadas; no hay medición en hardware ARM.

## Avance — 2026-12-06

`OpaquePredicates × PE × AArch64` amplía el trampoline con un gate de PE32+
ARM64 little-endian y exige que NOP y cave estén dentro de `.text` ejecutable.
La fixture SHA-256 prueba ambos predicados, dos funciones, estado ARM64, límites
de escritura, integridad del PE y rechazo sin NOP bajo Unicorn. Pasan 34 pruebas relacionadas; 2 quedaron omitidas por las condiciones de
plataforma. No se afirma ejecución nativa Windows ARM64. La matriz
sube de 157/242 a 158/242 celdas no oficiales con evidencia y deja 84
`not-supported`.

## Avance — 2026-12-06

`OpaquePredicates × Mach-O × AArch64` reemplaza únicamente NOPs alineados al
inicio de bloques en `__TEXT.__text` por ramas de cuatro bytes a una cave
acotada de 24 bytes. Predicados CBZ/CBNZ sobre XZR conservan registros y NZCV;
la fixture SHA-256 verifica dos funciones, ambos resultados, límites de
escritura y rechazo sin NOP candidato bajo Unicorn. Pasan 30 pruebas
relacionadas y 7 se omiten; no se afirma ejecución nativa Apple Silicon. La
matriz sube de
156/242 a 157/242 celdas no oficiales con evidencia y deja 85
`not-supported`.

## Avance — 2026-12-06

`PatternSubstitution × PE × ARMNT/Thumb` añade un preview que solo reescribe
`mov.w r0-r12, 0` sin actualizar flags a `eor.w` de cuatro bytes. La fixture
PE32 fijada por SHA-256 verifica los bytes, flags y ejecución bajo Unicorn, y
el rechazo sin escrituras de `movs`. Pasan siete pruebas focalizadas. La matriz
sube de 155/242 a 156/242 celdas no oficiales con evidencia y deja 86
`not-supported`; no se afirma ejecución nativa Windows ARM32.

## Avance — 2026-12-06

La comprobación de endianess ELF de StackStrings ahora rechaza cabeceras
truncadas sin indexarlas fuera de rango y conserva un resultado booleano
explícito. Pasan 18 pruebas focalizadas y mypy sobre los 606 módulos.

## Avance — 2026-12-06

El agregador de evidencia multiplataforma incorpora también los dos previews
Mach-O ARM64 recientes. El contrato de plataforma ahora exige sus casos de
prueba y Linux CI requiere el smoke emulado de los tres casos nuevos; el
reporte deja de marcarlos como celdas declaradas sin mapear.

## Avance — 2026-12-06

`StackStrings × Mach-O × AArch64` añade soporte experimental limitado a una
referencia directa y única `ADR` o `ADRP/ADD` a `x0`, seguida inmediatamente
por `BL`, en Mach-O ARM64 little-endian. La fixture fijada por SHA-256 prueba
una mutación real, desaparición del literal, límites de cave/text y preserva
resultado, SP, LR y NZCV bajo Unicorn; plain y XOR_ROLLING se rechazan sin
cambios. Pasan 45 pruebas StackStrings focalizadas/regresión. La matriz sube de
154/242 a 155/242 celdas no oficiales con evidencia y deja 87
`not-supported`; no se afirma ejecución nativa Apple Silicon.

## Avance — 2026-12-06

`PatternSubstitution × Mach-O × AArch64` añade la equivalencia de cuatro bytes
`mov Wd/Xd, WZR/XZR` a `eor` del mismo ancho. Una fixture Mach-O fijada por
SHA-256 verifica cambio únicamente dentro de `__TEXT.__text` y preserva
registros, SP, LR, NZCV y PC para tres estados bajo Unicorn. Pasan cuatro
pruebas focalizadas; no se afirma ejecución nativa. La matriz sube de 153/242 a
154/242 celdas no oficiales con evidencia y deja 88 `not-supported`.

## Avance — 2026-12-06

`StackStrings × PE32+ × AArch64` añade soporte preview para referencias
directas únicas `ADR` o `ADRP/ADD` a `x0` seguidas de `BL`, con cave ejecutable
separado y XOR_SINGLE o ADD_SHIFT. La fixture PE ARM64 fijada por SHA-256
comprueba que el literal desaparece y que resultado, SP, LR y flags se conservan
bajo Unicorn; no depende de compilar durante la prueba y no afirma ejecución
nativa Windows. Pasan 40 pruebas focalizadas/de regresión. La matriz sube de
152/242 a 153/242 celdas no oficiales con evidencia y deja 89
`not-supported`.

## Avance — 2026-12-06

`PatternSubstitution × PE32+ × AArch64` añade una sola equivalencia de tamaño
fijo: `mov Wd/Xd, WZR/XZR` a `eor` del mismo ancho. La fixture PE ARM64 exige
que solo cambien los cuatro bytes objetivo y compara registros, SP, LR, NZCV y
PC para tres entradas bajo Unicorn. Pasan 15 pruebas focalizadas; no se afirma
ejecución nativa Windows. La matriz sube de 151/242 a 152/242 celdas no
oficiales con evidencia y deja 90 `not-supported`.

## Avance — 2026-12-06

`ControlFlowFlattening × PE32+ × AArch64` añade un preview limitado a NOP sleds
alineados reemplazados por una rama sobre instrucciones inalcanzables. La
fixture PE fijada por SHA-256 comprueba mutación dentro de `.text`, layout
intacto y resultados equivalentes para dos entradas bajo Unicorn. Pasan nueve
pruebas CFF focalizadas/regresión; no se afirma ejecución nativa Windows. La
matriz sube de 150/242 a 151/242 celdas no oficiales con evidencia y deja 91
`not-supported`.

## Avance — 2026-12-06

`StackStrings × ELF × AArch64` añade soporte experimental para ELF64 little-
endian con una referencia directa `ADR` o `ADRP/ADD` a `x0` seguida
inmediatamente por `BL`. El stub usa un cave alineado, guarda/restaura LR y SP
y solo permite XOR_SINGLE y ADD_SHIFT; plain y XOR_ROLLING se rechazan sin
escrituras. La fixture compara el código de salida del ELF bajo Unicorn. Pasan
38 pruebas focalizadas y de regresión; la matriz sube de 149/242 a 150/242
celdas no oficiales con evidencia y deja 92 `not-supported`. La paridad global
continúa abierta y CI exact-main está pendiente.

## Avance — 2026-12-06

`DataFlowMutation × PE32+ × ARM64` añade soporte preview mediante un gate
explícito de formato y mantiene el subconjunto de instrucciones de registro en
funciones hoja sin ramas, llamadas ni memoria. La fixture PE ARM64 fijada por
SHA-256 demuestra tres mutaciones reales dentro de la función y `.text` y
compara registros, SP, LR y flags para tres entradas bajo Unicorn. Pasan 6
pruebas focalizadas; no se afirma ejecución nativa Windows ARM64. La matriz
sube de 148/242 a 149/242 celdas no oficiales con evidencia y deja 93
`not-supported`. La paridad global continúa abierta y CI exact-main está
pendiente.

## Avance — 2026-12-06

`PatternSubstitution × ELF × AArch64` añade una sola equivalencia de tamaño
fijo: `mov xN/xzr` o `mov wN/wzr` a `eor` del registro del mismo ancho. La
fixture ELF compilada requiere un cambio real de cuatro bytes y compara tres
valores de entrada bajo Unicorn. Pasan 13 pruebas focalizadas en total; la
matriz sube de 147/242 a 148/242 celdas no oficiales con evidencia y deja 94
`not-supported`. La paridad global continúa abierta y CI exact-main está
pendiente.

## Avance — 2026-12-06

`ControlFlowFlattening × Mach-O × ARM64` añade soporte experimental limitado
a tramos NOP alineados sustituidos por una rama sobre instrucciones
inalcanzables. El smoke nativo en Apple Silicon exige una mutación real dentro
de la función y `__text`, firma ad hoc verificada, y conserva salida, stderr y
código de salida del proceso. La prueba focalizada pasó en Python 3.15.2; la
matriz sube de 146/242 a 147/242 celdas no oficiales con evidencia y deja 95
`not-supported`. La paridad global continúa abierta y CI exact-main está
pendiente.

## Avance — 2026-12-06

`DataFlowMutation × ELF × AArch64` añade soporte experimental limitado a ELF
estático, funciones hoja lineales y una lista permitida de instrucciones de
registro. La fixture verifica cambio real de bytes, equivalencia para tres
entradas bajo Unicorn y rechazo sin mutación de funciones con ramas o acceso a
memoria. Pasan 5 pruebas focalizadas en Python 3.15.2; la matriz sube de
145/242 a 146/242 celdas no oficiales con evidencia y deja 96
`not-supported`. La paridad global continúa abierta y el CI exact-main está
pendiente.

## Avance — 2026-12-06

`ControlFlowFlattening × ELF × AArch64` añade una estrategia experimental
limitada a reemplazar tramos NOP alineados con una rama sobre instrucciones
inalcanzables. El fixture compila ELF AArch64 y compara dos entradas de la
función original y mutada bajo Unicorn; no acredita CFF general ni ejecución
nativa del proceso. Pasan 69 pruebas focalizadas; la suite unitaria local de
Python 3.15.2 pasa (6.251 passed, 7 skipped). La matriz sube de 144/242 a
145/242 celdas no oficiales con evidencia y deja 97 `not-supported`.
`cross_platform_parity` sigue abierto y CI exact-main de este avance está
pendiente.

## Avance — 2026-12-06

`DataFlowMutation × Mach-O × ARM64` añade soporte experimental acotado a
funciones hoja sin ramas ni llamadas: la sustitución elige destinos muertos
solo entre registros caller-saved de Darwin y rechaza formatos, instrucciones
de control y límites ABI no modelados. Un smoke nativo en Apple Silicon compila,
muta, firma y compara salida/estado del proceso antes y después; no acredita
ELF/PE ARM64 ni cobertura general de liveness. Pasan 53 pruebas focalizadas y
la suite unitaria local de Python 3.15.2 (6.248 passed, 7 skipped). La matriz
sube de 143/242 a 144/242 celdas no oficiales con evidencia y deja 98
`not-supported`; `cross_platform_parity` sigue abierto y CI exact-main de este
cambio está pendiente.

## Avance — 2026-12-06

Por decisión de alcance, se elimina `published_resistance_results` como
objetivo 1.0. El registro conserva esas mediciones como información, pero ya
no bloquea el readiness ni exige revisión humana del árbol actual. El reporte
`human_signoff: not-attested` queda como dato histórico, sin solicitud de nueva
revisión. Binary Ninja sigue opcional. El único bloqueo 1.0 vigente en el
readiness es `cross_platform_parity`; los reportes históricos se conservan sin
alterar sus resultados.

## Avance — 2026-12-06

`SelfModifyingCode × PE × x86-64` añade soporte experimental para PE32+ fijo
con ASLR desactivado, relocaciones ausentes e import `KERNEL32!VirtualProtect`
validado en un IAT de 8 bytes. El stub Win64 preserva registros, flags y estado
FX/XMM, respeta la ABI/shadow space, restaura la protección de página y falla
con traps distintos si alguna llamada falla. El fixture bajo Wine conserva el
código de salida 42, `GetLastError`, layout y protección; las escrituras quedan
dentro de `.text`. Pasan 50 tests unitarios, 7 tests de integración (1 skip
Linux-only), Ruff, Black y el chequeo del contrato/matriz. El smoke nativo
Windows x64 ya es obligatorio en CI, aún pendiente en este commit. La matriz
sube de 142/242 a 143/242 celdas no oficiales con evidencia y deja 99
`not-supported`. Los gates globales siguen abiertos.

## Avance — 2026-12-06

`PolymorphicEngine × Mach-O × x86` suma una celda experimental limitada a un
perfil de `InstructionSubstitution` únicamente. La prueba pública fija el
fixture existente `macho_x86_nop_insertion.o` (SHA-256
`b6452abdf552c924300dae24f439fc66eef95ac2b544a12a58cc74001028bc31`) y el seed
4; exige una sustitución real, escritura dentro de `__text`, reapertura del
objeto y preservación de EAX, ECX, EDX, EBP, ESP y flags definidos bajo
Unicorn. No acredita el perfil multi-stage predeterminado. El test focalizado
pasó y la suite unitaria completa pasó (6.241 passed, 7 skipped). CI exact-main
[`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
pasó los 24 jobs sobre `c00c7dc3`. La matriz avanza de 141/242 a
142/242 celdas no oficiales con evidencia y de 101 a 100 `not-supported`.
Los gates globales siguen abiertos.

## Avance — 2026-12-06

`ControlFlowFlattening` y `CodeMobility × Mach-O × x86` suman dos celdas
experimentales object-only/emuladas. CFF transforma NOPs con flags muertos y
conserva EAX, ESP y flags definidos bajo Unicorn; la fixture está fijada por
SHA-256 `522ed3ede88d1895c4d8a247e07aa64a7bb7db8c2e05e7700a4af45ad3472663`.
CodeMobility mueve realmente un bloque a una cave, actualiza el trampolín y
conserva EAX, EDI, ESP y flags; SHA-256
`643f5fa6667cec2b2dc8602036277811595fcc00fcf0f78d52269a813c225ff9`. Ambos
tests focalizados pasan en Python 3.15.2. La suite unitaria completa pasa
(6.240 passed, 7 skipped). CI exact-main
[`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
pasó los 24 jobs sobre `c00c7dc3`. La matriz avanza de 139/242 a 141/242
celdas no oficiales con
evidencia y de 103 a 101 `not-supported`. Los gates globales siguen abiertos.

## Avance — 2026-12-06

`FunctionOutlining × Mach-O × x86` suma una celda experimental object-only y
emulada. La fixture está fijada por SHA-256
`3c4d0ca66755c123063d48a02f2ce39fdd0d60ca56c33198ef9a7e0ebe55b405`; el pase
público reubica un chunk (`functions_outlined=1`, `chunks_relocated=1`) y el test
verifica reapertura, integridad Mach-O, escrituras dentro de `__text` y EAX,
EDI, ESP y flags definidos bajo Unicorn. No afirma ejecución nativa ni cobertura
general de funciones/ABI. El test focalizado pasa en Python 3.15.2; la suite y
CI exact-main [`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
pasaron (24 jobs). La matriz pasa de 138/242 a 139/242 celdas no
oficiales con evidencia y de 104 a 103 `not-supported`. Los gates globales
siguen abiertos.

## Avance — 2026-12-06

`BlockReordering × Mach-O × x86` suma una celda experimental object-only y
emulada. La fixture está fijada por SHA-256
`8c79f51ac10f2a50157a6e909e0b2f252dfa6d7cf39443b57eba4748eb37e906`; el test
reordena cuatro bloques de una función y verifica reapertura/layout Mach-O y
EAX, EDI, ESP y flags definidos bajo Unicorn. No afirma ejecución nativa ni
cobertura general de binarios. La suite unitaria pasó (6.237 passed, 7 skipped)
y los cinco tests de integración Mach-O i386 para BlockReordering, StackStrings,
ShortJumpPatching, DataFlowMutation y OpaquePredicates pasan en Python 3.15.2.
CI exact-main [`47685956455`](https://github.com/seifreed/r2morph/actions/runs/47685956455)
pasó los 24 jobs; el run anterior había encontrado una aserción obsoleta, ya
corregida. La matriz
pasa de 137/242 a 138/242 celdas no
oficiales con evidencia y de 105 a 104 `not-supported`. Los gates globales
siguen abiertos.

## Avance — 2026-12-06

`StackStrings × Mach-O × x86` suma una celda experimental object-only y
emulada para una referencia cdecl directa `push`/`call`. La fixture dedicada
está fijada por SHA-256
`632d781ef7ce5ebd17fbb2d63c313e39c25210001b80b28082a8e12102265e00`; la prueba
usa el pase público, verifica que el literal desaparece, compara EAX, ESP y
flags definidos bajo Unicorn, y valida reapertura/layout Mach-O. No afirma
ejecución nativa ni cobertura general de referencias. La suite unitaria pasa
(6.236 passed, 7 skipped) y los cuatro tests de integración Mach-O i386 para
StackStrings, ShortJumpPatching, DataFlowMutation y OpaquePredicates pasan en
Python 3.15.2. CI exact-main run `47676302644` passed all 24 jobs on source
`9ab05e90`. La matriz pasa de 136/242 a 137/242 celdas no oficiales con
evidencia y de 106 a 105 `not-supported`. Los gates globales siguen abiertos.

## Avance — 2026-12-06

`OpaquePredicates × Mach-O × x86` suma una celda experimental object-only y
emulada. La fixture está fijada por SHA-256
`ef41e789f64ef8d943617d9ee7b0602d7cf75f2398b8e1468603ed1eb1588c10`; el pase
inserta un predicado siempre falso y reubica un bloque mediante trampoline
`rel32`. El test comprueba los resultados 207/107, ESP y flags definidos bajo
Unicorn para tres valores, además de radare2 reopen y cabecera/tamaño
inalterados. No afirma ejecución nativa. La prueba focalizada pasa en Python
3.15.2; falta CI exact-main. La matriz pasa de 135/242 a 136/242 celdas no
oficiales con evidencia y de 107 a 106 `not-supported`. Los gates globales
siguen abiertos.

## Avance — 2026-12-06

`DataFlowMutation × Mach-O × x86` suma una celda experimental object-only y
emulada. La fixture dedicada está fijada por SHA-256
`15ee23ce24f5cb33de76806811c2a5b1ccb42ad5914e799b5916655ad51c5e70`; el pase
cambia un `mov ecx, 123` por `mov eax, 123`, y la prueba comprueba reapertura con
radare2, cabecera/tamaño inalterados y EAX, ESP y flags definidos bajo Unicorn
para tres valores. No afirma ejecución nativa ni cobertura general de
instrucciones. La prueba focalizada pasa en Python 3.15.2; falta CI exact-main.
La matriz pasa de 134/242 a 135/242 celdas no oficiales con evidencia y de 108
a 107 `not-supported`. Los gates globales siguen abiertos.

## Avance — 2026-12-06

`ShortJumpPatching × Mach-O × x86` suma una celda preview con evidencia
object-only/emulada limitada a `jecxz`. La fixture i386 fijada por SHA-256
`a4b4bbb4bfd4f7c6acac36b98f293a62f8dadcb70bc907e48f7eb26d54e74ee6` comprueba
el salto local y el trampolín near, reapertura con radare2, cabecera/tamaño
inalterados y equivalencia de rama, ESP y flags definidos bajo Unicorn para
tres valores de ECX. No afirma ejecución nativa ni cubre otros mnemonics
`loop*`. La prueba focalizada pasa en Python 3.15.2; falta CI exact-main. La
matriz pasa de 133/242 a 134/242 celdas no oficiales con evidencia y de 109 a
108 `not-supported`. Los gates globales siguen abiertos.

## Avance — 2026-12-06

La medición de resistencia de la VM clasifica ahora el crecimiento por fixture
como `observed`, `not-exercised` o `failed`, y publica contadores separados.
Una fixture sin regiones anidadas ya no se considera evidencia positiva; el
agregado exige al menos una fixture ejercitada y cero fallidas para declarar
crecimiento observado. Añadí regresiones para la clasificación y la transición
de profundidad 1 a 2. La suite focalizada pasa; los informes de resistencia
históricos se conservan como evidencia informativa. La revisión humana
independiente y los resultados de resistencia publicados no forman parte de los
objetivos pendientes.

## Avance — 2026-12-06

`PatternSubstitution × Mach-O × x86` suma una celda experimental de evidencia
object-only/emulada. La fixture dedicada está fijada por SHA-256
`522ef07461c11cef576db131b35cba9ead0ef1f39026f46097617eedbd4340bf`; con seed
0, el pase transforma `and eax, 0` (`83e000`) en `sub eax, eax` más NOP
(`29c090`). La prueba comprueba bytes externos, cabecera, tamaño, reapertura
con radare2 y registros/ESP/flags definidos con Unicorn para cinco entradas.
Pasaron las pruebas focalizadas, Ruff, formato y `git diff --check`; falta CI
exact-main. La matriz pasa de 132/242 a 133/242 celdas no oficiales con
evidencia y de 110 a 109 `not-supported`. Sin claim de ejecución nativa; los
gates de paridad global y resistencia siguen abiertos.

## Avance — 2026-12-06

`AntiDisassembly × Mach-O × x86` suma una celda experimental object-only. La
fixture i386 fijada por SHA-256
`b8020f78ebfb1a9c2298d4a00647abd42b720d46899bdcd481464891adfabc3f` cambia
solo cuatro bytes NOP (`90909090`) por el decoy de cuatro bytes `eb02e800`,
conserva tamaño/cabecera y vuelve a abrir con radare2. La prueba focalizada
local y el CI exact-main [`47663753048`](https://github.com/seifreed/r2morph/actions/runs/47663753048)
pasaron; el job de integración ejecuta `tests/integration -m "not slow"`.
No se afirma ejecución nativa.
La matriz pasa de 131/242 a 132/242 celdas no oficiales con evidencia y de
111 a 110 `not-supported`; los gates globales siguen abiertos.

## Avance — 2026-12-06

El CI exact-main [`47658513274`](https://github.com/seifreed/r2morph/actions/runs/47658513274)
terminó con 24/24 jobs exitosos sobre `6484b920`: suites Python 3.12–3.15 en
Linux, Windows, macOS Intel y macOS ARM, más integración, smokes del producto,
wheel instalado, lint, typecheck y fuzz/property. Actualicé el resumen de
validación del README. Esta evidencia no cierra los gates de paridad
multiplataforma ni de resultados de resistencia publicados, que siguen
abiertos.

## Avance — 2026-12-06

Actualicé tres pendientes de README con el agregado exact-source
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770):
NOP Mach-O i386 object-only pasó en el job macOS ARM64 (39 tests); OpaquePredicates
ELF x86-32 pasó en el job Linux nativo (24 tests); y AntiDisassembly PE x86 y
x86-64 pasó en Windows (46 tests). Las evidencias son por fixture y no amplían
las claims de paridad.

## Avance — 2026-12-06

Corregí el último pendiente obsoleto encontrado en README para APIHashing PE:
el aggregate exact-source [`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
ejecutó y pasó ambos smokes nativos Windows, x86 y x86-64, dentro de 46 tests
pasados (11 deseleccionados). La evidencia queda limitada a esas fixtures y no
afirma paridad general de PE.

## Avance — 2026-12-06

Concluí la revisión de pendientes exact-main que tenían evidencia posterior.
Windows PE run [`47095563354`](https://github.com/seifreed/r2morph/actions/runs/47095563354)
pasó 32/32 casos, incluidos BlockReordering PE x86 y x86-64. El aggregate Intel
macOS [`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
pasó los casos StackStrings e ImportObfuscation Mach-O x86-64 bajo Rosetta.
Actualicé README y ledger; las afirmaciones siguen acotadas por fixture y no
declaran paridad global.

## Avance — 2026-12-06

Reemplacé dos pendientes obsoletos del ledger. El aggregate exact-source
[`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
pasó la fixture Mach-O x86-64 ImportObfuscation bajo Rosetta. CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó el test estructural de NOP PE ARM64; el runtime nativo sigue respaldado
solo por el smoke Windows ARM64 de una fixture. La paridad multiplataforma
continúa abierta.

## Avance — 2026-12-06

Validé localmente el código publicado con Python 3.15.2: la suite unitaria
completa no lenta terminó con 6.232 pruebas pasadas y 7 omitidas en 152,65 s.
Incluye el contrato de soporte de los 22 pases. Ruff, Black, el chequeo de la
matriz y `git diff --check` también pasaron. El CI exact-main del commit actual
seguía en cola al registrar este resultado.

## Avance — 2026-12-06

Reconcilié el ledger con el CI exact-main `47635852806`: sus logs pasan los
smokes nativos Linux ELF x86-32 de API hashing, CodeMobility, FunctionOutlining
y el perfil acotado de PolymorphicEngine, además de los casos AntiDisassembly,
ShortJumpPatching y StackStrings. Las implementaciones de esos casos usan
ejecución nativa en Linux x86-64. El caso DataFlowMutation solo emula con
Unicorn, así que sigue sin evidencia nativa. También pasó el test estructural
de NOP insertion Mach-O ARMv7. Actualicé `docs/release-blockers.md` y el resumen
del README sin ampliar los claims de soporte; las limitaciones de fixtures y el
gate de paridad permanecen.

## Avance — 2026-12-06

Corregí una nota obsoleta en `docs/release-blockers.md`: el smoke object-only
de NOP insertion para Mach-O i386 ya estaba cubierto por CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806),
24/24 jobs. El log del job registra el test específico como pasado. La nota
ahora conserva el límite estructural/object-only y el gate de paridad abierto;
no afirma ejecución nativa.

## Avance — 2026-12-06

La prueba contractual de soporte ahora cubre los 22 pases de la matriz y sus
12 combinaciones de formato/arquitectura. Detectó siete declaraciones runtime
que aceptaban Mach-O x86 sin evidencia publicada: `APIHashing`,
`CodeMobility`, `DataFlowMutation`, `FunctionOutlining`,
`ImportTableObfuscation`, `PolymorphicEngine` y `StackStrings`. Los siete pases
declaran ahora sus cinco celdas exactas; Mach-O x86 queda rechazado. No cambia
la lógica de mutación ni aumenta las 131/242 celdas no oficiales evidenciadas;
111 siguen `not-supported` y los gates globales permanecen abiertos. Pasaron
165 pruebas focalizadas, Ruff, Black, `support_matrix.py --check` y
`git diff --check`.

## Avance — 2026-12-06

El contrato de evidencia PE x86 `SelfModifyingCode` ahora exige el caso tanto
en el smoke nativo de Windows como en el reporte diferencial agregado. La
primera suite unitaria detectó que el nuevo paso no estaba en dos contratos;
se añadieron el mapeo de pass/caso y el selector explícito para que CI ejecute
un solo test. Pasan los 31 contratos relacionados y la suite unitaria completa
en Python 3.14.10 (`6223 passed`). El CI exact-main
[`47648224964`](https://github.com/seifreed/r2morph/actions/runs/47648224964)
detectó un fallo real en Windows: el original devuelve 42 y el mutado termina
en `STATUS_BREAKPOINT` dentro de la ruta de error de `VirtualProtect`, aunque
Wine local pasa. El smoke exact-main
[`47650179554`](https://github.com/seifreed/r2morph/actions/runs/47650179554)
con traps distintos confirmó que falla el primer cambio a RWX, no la
restauración. Añadí una preprueba C que solicita la misma protección de página
antes de probar el stub, para separar un rechazo de Windows de un problema en
los argumentos o estado de la llamada generada. Windows permite el probe C.
Radare2 reporta target/cave como VA en Windows y como RVA en local; el stub
sumaba la base otra vez y pedía `0x8042000`. Ahora normaliza con el `baddr` de
radare2 y los límites PE; una prueba exige bytes iguales con entradas VA y RVA.
El test Wine pasa localmente; el artefacto JUnit del smoke exact-main
[`47652213508`](https://github.com/seifreed/r2morph/actions/runs/47652213508)
registra 1 prueba pasada y 0 fallos. El workflow fue sustituido antes de
completar el resto de jobs. Esta evidencia valida solo la fixture, no la
paridad general de PE x86.

`SelfModifyingCode` añade únicamente la celda experimental PE32 x86. El pase
exige image base fija, ASLR desactivado, relocations eliminadas e import IAT
verificada de `KERNEL32!VirtualProtect`; PE32+, imágenes relocalizables y una
IAT no verificable se rechazan sin mutación. El stub conserva registros, flags
y estado x87/SSE, restaura la protección de página y entra en `int3` si falla
`VirtualProtect`. La prueba MinGW/Wine compara exit code 42, preserva
`GetLastError` y verifica la protección antes y después. Pasaron 249 pruebas
focalizadas en Python 3.14.10, con una omisión del caso ELF x86-64 que exige
Linux; Ruff, Black, mypy focalizado, actionlint, el contrato de matriz y
`git diff --check` pasan. El smoke nativo de Windows queda pendiente del CI
exact-main. La matriz pasa de 129/242 a 130/242 celdas no oficiales con
evidencia y deja 112 `not-supported`; los gates globales siguen abiertos.

## Avance — 2026-12-06

`DeadCodeInjection`, `InstructionSubstitution` y `NopInsertion` ahora declaran
las 12 celdas que constan en la matriz; `ShortJumpPatching` declara sus cinco
celdas y excluye Mach-O x86. `InstructionSubstitution` y `NopInsertion`
incluyen x86 en la dimensión declarada. Un contrato parametrizado compara
`.supports()` con las `target_cells` publicadas en las 12 combinaciones del
universo. Pasaron 146 pruebas focalizadas, `support_matrix.py --check`, Ruff,
Black y `git diff --check`. No cambia la lógica de mutación.

## Avance — 2026-12-06

`OpaquePredicatePass` ahora declara las cinco celdas que constan en la matriz:
ELF y PE x86/x86-64, y Mach-O x86-64. Antes heredaba el default ELF x86-64 del
pase base y ocultaba cuatro celdas con evidencia. El test verifica las cinco y
rechaza Mach-O i386. Pasaron 143 pruebas focalizadas, `support_matrix.py
--check`, Ruff, Black y `git diff --check`; el cambio solo actualiza metadatos.

## Avance — 2026-12-06

`ControlFlowFlattening` ya declara las cinco celdas que constan en la matriz:
ELF y PE x86/x86-64, y Mach-O x86-64. Antes heredaba el default ELF x86-64 del
pase base y ocultaba cuatro celdas con evidencia. El test verifica las cinco y
rechaza Mach-O i386. Pasaron 143 pruebas focalizadas, `support_matrix.py
--check`, Ruff, Black y `git diff --check`; solo cambia metadatos de soporte.

## Avance — 2026-12-06

`BlockReordering` también limita su contrato a las cinco celdas que constan en
la matriz: ELF y PE x86/x86-64, y Mach-O x86-64. Una prueba verifica las cinco
y rechaza Mach-O i386 y PE AArch64, que antes se inferían por producto
cartesiano sin evidencia. Pasaron 143 pruebas focalizadas,
`support_matrix.py --check`, Ruff, Black y `git diff --check`; el conteo de
celdas evidenciadas no cambia.

## Avance — 2026-12-06

`AntiDisassembly` ya declara exactamente las cinco celdas con evidencia en la
matriz: ELF y PE x86/x86-64, y Mach-O x86-64. El contrato de regresión verifica
que Mach-O i386 y PE AArch64 se reporten como no soportados; el README describe
los límites del pase. Pasaron 143 pruebas focalizadas, `support_matrix.py
--check`, Ruff, Black y `git diff --check`. No cambia el número de celdas
evidenciadas ni implica soporte fuera de esos targets.

## Avance — 2026-12-06

`PatternSubstitution` declara celdas exactas en vez de inferir el producto
cartesiano de formatos y arquitecturas: ELF x86/x86-64, PE x86/x86-64 y Mach-O
x86-64. El contrato de soporte verifica también que Mach-O i386 y PE AArch64
se reporten como no soportados; el README documenta esos límites. Pasaron 328
pruebas focalizadas, `support_matrix.py --check`, Ruff, Black y
`git diff --check`. Este cambio corrige declaraciones de soporte sin ampliar
las capacidades del pase.

## Avance — 2026-12-06

`ConstantUnfolding` añade una celda experimental Mach-O i386 object-only con
una fixture fijada por SHA-256
`c954a48666bf2fc9e5a7cccd26c43201e2944fc1944f073ce373f2462dc945da`. La prueba
aplica `mov ecx, 0` → `sub ecx, ecx` con relleno NOP, compara bytes, cabecera,
tamaño, reapertura con radare2 y observables de función emulados con Unicorn.
EFLAGS queda fuera porque el ABI i386 los considera caller-clobbered; no se
afirma ejecución nativa. Pasaron la integración focalizada, 232 contratos
soporte/release, `support_matrix.py --check`, Ruff, Black y `git diff --check`.
La matriz pasa de 130/242 a 131/242 celdas no oficiales con evidencia y deja
111 `not-supported`; los gates globales continúan abiertos.

## Avance — 2026-12-06

`InstructionExpansion` añade una celda experimental Mach-O i386 object-only
para `shl eax, 1` (`d1e0`) → `add eax, eax` (`01c0`). La fixture dedicada está
fijada por SHA-256
`110d07fb996ec3fb698d4bd387c5677e3c20d36163c1eb515462172c65a51d5c`; la prueba
verifica una única expansión de dos bytes, objeto reabierto, tamaño/cabecera y
que no cambian otros bytes. Unicorn compara EAX, CF/PF/ZF/SF/OF y el resultado de
un `jz` posterior para seis entradas; excluye AF, indefinido tras SHL. Pasaron
el test focalizado, Ruff, Black y el chequeo de matriz localmente. El CI
exact-main [`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó 24/24 jobs sobre `c719ae03`: 1.636 integraciones aprobadas, 158 omitidas y
dos deseleccionadas. Python 3.15 pasó en Ubuntu, Windows, macOS ARM e Intel; el
job unitario remoto pasó 6.219 y omitió dos, y localmente pasaron los 6.221
unitarios con Python 3.15.2. Es evidencia object-only/emulada, sin ejecución
nativa. El mismo log de integración confirma los antiguos casos pendientes de
NOP insertion object-only Mach-O i386 y ARMv7. La matriz pasa de 128/242 a
129/242 celdas no oficiales con evidencia y deja 113 `not-supported`; los gates
globales siguen abiertos.

## Avance — 2026-12-06

`ConstantUnfolding` añade una celda experimental PE ARMNT Thumb-1 limitada a
`movs rN, #0` con `r0`–`r7`. El pase usa el encoding de dos bytes `eors rN, rN`
(`4940` para `r1`), que actualiza N/Z y conserva C/V. La fixture dedicada de 20
bytes, compilada con Clang y `lld-link`, está fijada por SHA-256
`bbb6c3929626e01ab3a035af3a791f5bdf63de36d8d21a09ded7ceeb4d2fd375`. La prueba
verifica el pase, bytes exactos, cabecera/tamaño, reapertura con radare2 y
equivalencia de R1/CPSR con cuatro estados C/V usando Unicorn. También comprueba
que el helper no extiende la regla a ELF/Mach-O ARM, PE x86 ni r8. Pasaron 19
pruebas relacionadas, Ruff y Black localmente. No se afirma ejecución nativa de
Windows ARM32; el CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó 24/24 jobs sobre un árbol que incluye esta fixture. La matriz pasa de
127/242 a 128/242 celdas no oficiales con evidencia y deja 114
`not-supported`; los gates globales siguen abiertos.

## Avance — 2026-12-06

`DeadCodeInjection` añade una celda experimental Mach-O i386 object-only. La
fixture de 20 bytes, compilada de forma reproducible con Clang y fijada por
SHA-256 `383bbabf2d95794efa293d0466d620a4ee9faccbaee480d1980cbeb71121860c`,
reemplaza únicamente dos NOP (`9090`) por el self-MOV de dos bytes `mov esi,
esi` (`89f6`). La prueba comprueba una sola inyección, bytes exactos, resto del
objeto intacto, cabecera/tamaño y reapertura con radare2. Pasaron el test
focalizado, Ruff y Black localmente. Es evidencia object-only, sin ejecución
nativa; el CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó 24/24 jobs sobre un árbol que incluye esta fixture. La matriz pasa de
126/242 a 127/242 celdas no oficiales con evidencia y deja 115 `not-supported`;
los gates globales siguen abiertos.

## Avance — 2026-12-06

`InstructionExpansion` añade una celda experimental PE ARMNT Thumb-2. Una
fixture de 20 bytes, compilada con Clang y `lld-link` y fijada por SHA-256
`ff45c3a48c242d98e09c73eed278956b5a7da4afc1a1b1098f7defb0f62dc9f6`, cambia
solo `lsl.w r1, r1, #1` (`4fea4101`) por `add.w r1, r1, r1` (`01eb0101`). Ambas
instrucciones son Thumb-2 non-S de cuatro bytes. El test comprueba los bytes,
función, cabecera, tamaño y reapertura con radare2; Unicorn compara R0–R6 y CPSR
con cuatro estados C/V. Pasaron el test nuevo (junto al Mach-O focalizado: 2
passed), 19 regresiones relacionadas (una omisión preexistente), Ruff y Black.
No se afirma ejecución nativa de Windows ARM32. El CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó 24/24 jobs sobre un árbol que incluye esta fixture. La matriz pasa de
125/242 a 126/242 celdas no oficiales con evidencia y deja 116 `not-supported`;
los gates globales siguen abiertos.

## Avance — 2026-12-06

`RegisterSubstitution` añade una celda experimental Mach-O i386 object-only.
La fixture propia está compilada para i386 Mach-O y fijada por SHA-256
`b21f0047727fa0bad64f8d19e075017b3dd3a46f4af3563effa420fe1d4edf41`. El test
cambia solo `mov ecx, ecx` (`89c9`) por `mov edx, edx` (`89d2`), conserva tamaño
y cabecera, y comprueba la reapertura con radare2. Pasaron el test focalizado,
35 pruebas relacionadas (una omisión preexistente), Ruff y Black localmente.
Es evidencia estructural del objeto, sin ejecución nativa; el CI exact-main
[`47635852806`](https://github.com/seifreed/r2morph/actions/runs/47635852806)
pasó 24/24 jobs sobre un árbol que incluye esta fixture. La matriz pasa de
124/242 a 125/242 celdas no oficiales con evidencia y deja 117 `not-supported`;
los gates globales siguen abiertos.

## Avance — 2026-12-06

La campaña adversarial exact-source [`47607326376`](https://github.com/seifreed/r2morph/actions/runs/47607326376)
terminó 33/33 jobs sobre el código `8f6d1e89`: 362 fixtures, 22 pases,
7.964 pares y 71.676 ejecuciones de analizadores; no hubo errores ni filas
ausentes. Se publican el agregado hash-bound y tres evidencias VM: paridad
semántica en 15 fixtures y 10 seeds, diversidad de bytecode/handlers y cero
coincidencias normalizadas exactas entre seeds. La salida marca explícitamente
IDA Pro no disponible (`idat` ausente en el runner; 7.964 filas) y Binary Ninja
opcional no disponible. El benchmark VM automatizado pasó, pero su revisión
adversarial humana sigue pendiente. `cross_platform_parity` y
`published_resistance_results` siguen abiertos; la evidencia no demuestra
resistencia general.

## Avance — 2026-12-06

El diferencial exact-source [`47604409770`](https://github.com/seifreed/r2morph/actions/runs/47604409770)
terminó 86/86 jobs sobre el código `8f6d1e89`. El agregador cubrió 146 casos
en seis plataformas sin fallos, errores ni omisiones. En ELF x86-32 quedaron
incluidos ShortJumpPatching, StackStrings, APIHashing con un import PLT real,
ImportObfuscation con un import real, FunctionOutlining y PolymorphicEngine.
El agregado Windows PE completó 46 casos, incluidos APIHashing x86 y x86-64;
macOS x86-64 incluyó ImportObfuscation bajo Rosetta.
Se publica el resumen comprimido y una prueba que fija hashes, casos requeridos
y estado de los gates. Esta evidencia acotada corrige estados pendientes de esos
casos, incluidos los smokes APIHashing Windows PE x86 y x86-64; no cierra
`cross_platform_parity` ni resistencia general.

## Avance — 2026-12-06

Las siete integraciones PE ARM32/ARM64 que fallaban bajo radare2 6.2.2
consultaban el RVA fijo `0x1000`, mientras el analizador devolvía direcciones
virtuales con la image base. Ahora las pruebas derivan la dirección desde la
sección `.text` y mantienen las aserciones exactas sobre función, bytes
reescritos, cambios en el archivo, tamaño e integridad de la imagen. Las siete
pruebas pasan localmente con radare2 6.2.6 y el CI exact-main
[`47603096668`](https://github.com/seifreed/r2morph/actions/runs/47603096668)
pasó 24/24 jobs con radare2 6.2.2; la integración quedó en 1.627 aprobadas,
158 omitidas, 2 deseleccionadas y cero fallos. Python 3.15 pasó en Ubuntu,
Windows, macOS ARM y macOS Intel. Esta corrección no amplía las afirmaciones de
soporte; la paridad general sigue abierta.

El mismo CI exact-main confirmó en Linux x86-64 la integración nativa que
virtualiza `not` sobre memoria TLS `fs:` y comprueba la rama condicional
posterior: `test_virtualized_tls_not_preserves_flags_for_conditional_branch`
pasó en `47603096668`. El resultado se limita a esa fixture y no extiende las
garantías del virtualizador a excepciones, unwind u otros targets.

## Avance — 2026-12-06

`CodeVirtualization` ahora transforma instrucciones `not` sobre memoria FS/GS
cuando el ancho está explícito (byte, word, dword o qword) y la dirección es un
desplazamiento del segmento o base más desplazamiento. El handler conserva la
operación NOT nativa y, por tanto, el estado lógico de flags usado por ramas
condicionales de la VM; no se amplía a operandos FS/GS indexados. Las pruebas
unitarias verifican segmentos, anchos, formas de dirección, clave de handler,
bytes de bytecode y liveness de flags. Se añadió una integración ELF x86-64 que
comprueba la mutación y la rama condicional tras NOT; pasó nativamente en Linux
x86-64 en el CI exact-main `47603096668`. Esta evidencia se limita a la fixture.

## Avance — 2026-12-06

`InstructionSubstitution` añade una celda experimental Mach-O i386 object-only
reutilizando la fixture NOP existente. El test define explícitamente la función
que `aa` no descubre; el pase cambia solo `mov eax, eax` (`89c0`) por la
codificación equivalente de dos bytes `9090`. Tamaño, cabecera y resto del
objeto se conservan; no se afirma ejecución. La matriz pasa de 118/242 a
119/242 celdas no oficiales con evidencia.

## Avance — 2026-12-06

`InstructionSubstitution` añade una celda experimental Mach-O ARMv7 object-only
reutilizando la fixture ARM32 existente. La prueba define la función que `aa` no
descubre; con seed 0, cambia solo `mov r2, r2` (`0220a0e1`) por `bic r2, r2,
#0` (`0020c2e3`), identidad de cuatro bytes que conserva los flags. El tamaño,
la cabecera y el resto del objeto se conservan; no se afirma ejecución. La
matriz pasa de 119/242 a 120/242 celdas no oficiales con evidencia.

## Avance — 2026-12-06

`RegisterSubstitution` añade una celda experimental Mach-O ARMv7 object-only
reutilizando la misma fixture ARM32. Con seed 0, el test define explícitamente
la función y cambia solo `mov r2, r2` (`0220a0e1`) por `mov r1, r1`
(`0110a0e1`), un self-MOV de cuatro bytes sin efectos de estado. El tamaño,
cabecera y resto del objeto permanecen iguales; no hay evidencia de ejecución
nativa. La matriz pasa de 120/242 a 121/242 celdas no oficiales con evidencia.

## Avance — 2026-12-06

`InstructionExpansion` añade una celda experimental Mach-O ARMv7 con una
fixture de objeto dedicada, compilada con Clang para `armv7-apple-ios7.0`. El
pase sustituye solo `lsl r1, r1, #1` (`8110a0e1`) por `add r1, r1, r1`
(`011081e0`), manteniendo anchura, cabecera y tamaño. Unicorn ejecuta el cuerpo
antes del retorno y conserva `r0=42`, los registros comprobados y CPSR. Es una
evidencia estructural y emulada acotada; no se afirma runtime nativo. La matriz
pasa de 121/242 a 122/242 celdas no oficiales con evidencia.

## Avance — 2026-12-06

`ConstantUnfolding` añade una celda experimental Mach-O ARMv7 reutilizando la
fixture de objeto de InstructionExpansion. Con seed 7, `mov r2, 0`
(`0020a0e3`) cambia a `eor r2, r2, r2` (`022022e0`); la instrucción sigue
ocupando cuatro bytes y el pase cambia solo esos bytes. La prueba comprueba
registro, cabecera, tamaño y reapertura; Unicorn obtiene los mismos registros y
CPSR hasta antes de `bx lr`. La evidencia es de objeto y emulación acotada, no
de runtime nativo. La matriz pasa de 122/242 a 123/242 celdas no oficiales con
evidencia.

## Avance — 2026-12-06

`DeadCodeInjection` añade una celda experimental Mach-O ARMv7 con una fixture
de objeto dedicada que contiene un NOP A32 de cuatro bytes. Con seed 0, el pase
lo reemplaza por `mov r5, r5` (`00f020e3` → `0550a0e1`), sin cambiar tamaño,
cabecera ni otros bytes. Unicorn compara el cuerpo hasta antes de `bx lr` y
conserva los registros observados y CPSR; radare2 reabre el objeto. Es evidencia
acotada de objeto y emulación, sin runtime nativo. La matriz pasa de 123/242 a
124/242 celdas no oficiales con evidencia.

## Avance — 2026-12-06

`InstructionSubstitution` añade una celda experimental PE ARMNT Thumb sobre la
fixture PE fijada existente. Con seed 0, el NOP `00bf` se sustituye por `mov
r8, r8` (`c046`), sin crecimiento ni cambios fuera de esa instrucción; el
retorno `r0=42`, `bx lr`, tamaño y cabeceras se conservan. La prueba estructural
local pasa y radare2 reabre el PE. La matriz sube de 117/242 a 118/242 celdas
no oficiales con evidencia. No afirma ejecución nativa de Windows ARM32.

## Avance — 2026-12-06

`RegisterSubstitution` añade una celda experimental PE ARMNT Thumb: renombra
`r1` a `r2` en un `movs` y un `adds` de 16 bits, registra dos cambios exactos y
conserva `r0=42`, `bx lr`, tamaño y cabeceras PE. La prueba estructural local
confirma ARMNT (`0x1c4`), Thumb y reapertura por radare2. La matriz pasa de
116/242 a 117/242 celdas no oficiales con evidencia. No afirma ejecución
nativa de Windows ARM32.

## Avance — 2026-12-06

`DeadCodeInjection` añade una celda experimental PE ARMNT Thumb con fixture
propia: un único NOP de dos bytes pasa a `mov r6, r6`; no cambian otros bytes,
tamaño ni cabecera PE. La prueba estructural local confirma ARMNT (`0x1c4`), modo
Thumb y reapertura por radare2. La matriz sube de 115/242 a 116/242 celdas no
oficiales con evidencia. No afirma ejecución nativa de Windows ARM32.

## Avance — 2026-12-06

`DeadCodeInjection` añade un preview estructural PE ARM64 sobre una fixture
propia: en una función de 20 bytes reemplaza un único NOP de cuatro bytes por
`mov x11, x11`; solo cambian esos cuatro bytes y se conservan tamaño y cabecera.
El test estructural pasó localmente. El smoke nativo pasó en el run exact-main
[`47596431832`](https://github.com/seifreed/r2morph/actions/runs/47596431832),
para el source `39466dd69e5e921eb0dbbb0e53b0053f2ff0e718`: siete casos Windows
ARM64, cero fallos, errores u omisiones; hash SHA-256 del JUnit
`481be59f3a2b84b80455208e61cd4f48089692f5049a850b35dafedf674bf1b2`. La matriz
sube de 114/242 a 115/242 celdas no oficiales con evidencia. Este caso acotado
no afirma paridad PE general.

## Avance — 2026-12-06

`InstructionExpansion` añade un preview PE ARM64 con fixture propia. Un `mov`
self no-op mantiene la función por encima del mínimo de 20 bytes del pase; el
único cambio real es `lsl w3, w3, #1` → `add w3, w3, w3`, ambos de cuatro bytes,
con salida equivalente y sin crecimiento. Pasó el test estructural local; el
smoke nativo pasó en el run exact-main
[`47595574131`](https://github.com/seifreed/r2morph/actions/runs/47595574131),
para el source `3446ddc9be79b8767dc3b50095ff23dfbf950cea`: seis casos Windows
ARM64, cero fallos, errores u omisiones; hash SHA-256 del JUnit
`a3f8a7d3a600da020bbe5bb077f2fda8bf2761b9833cb32cf5cc139de2a17a2a`.
La matriz pasa de 113/242 a 114/242 celdas no oficiales con evidencia. Este caso
acotado no afirma paridad PE general.

## Avance — 2026-12-06

`ConstantUnfolding` añade una celda preview estructural PE ARM64. Con límite de
dos candidatos y seed 0, solo se transforman dos constantes a ORR-immediates
equivalentes; cada registro de mutación tiene bytes distintos antes y después,
solo cambian esos ocho bytes y el tamaño no aumenta. El test estructural pasó;
el smoke nativo quedó exigido por el JUnit de Windows ARM64 y su pendiente
exact-main se resolvió en la ejecución citada a continuación. La matriz sube de
112/242 a 113/242 celdas no oficiales con
evidencia; no se afirma paridad PE general. El job Windows ARM64 del run
exact-main [`47594986425`](https://github.com/seifreed/r2morph/actions/runs/47594986425)
pasó los cinco casos exigidos (NOP, StringObfuscation, RegisterSubstitution,
InstructionSubstitution y ConstantUnfolding), con cero fallos, errores u
omisiones; SHA-256 del JUnit: `eda604debb1ba00946f4d9e078acf7d0bbe71a21e04714e79c619960600dffe6`.

## Avance — 2026-12-06

`InstructionSubstitution` añade el preview estructural PE ARM64 sobre la fixture
ARM64 existente. Con seed fijo, dos `mov` inmediatos se reescriben como alias ORR
equivalentes, sin cambiar tamaño; la rutina principal y el retorno 42 permanecen
intactos. El job Windows ARM64 ejecuta y exige el smoke nativo por JUnit. El run
exact-main [`47594551289`](https://github.com/seifreed/r2morph/actions/runs/47594551289)
pasó los cuatro casos ARM64 requeridos (NOP, StringObfuscation,
RegisterSubstitution e InstructionSubstitution), con cero fallos, errores u
omisiones; SHA-256 del JUnit: `645164fdccba3618dba1584bc5ae84fb6d9ad9866f4381e10326a56152adc902`.
Pasaron 81 pruebas focalizadas locales; una quedó omitida localmente porque
requiere el runner Windows ARM64. La matriz subió de 111/242 a 112/242 celdas no
oficiales con evidencia. Esto acredita la fixture, no paridad PE general.

## Avance — 2026-12-06

`RegisterSubstitution` incorpora un preview estructural PE ARM64 sobre una
fixture existente: una instrucción `mov w3, w3` se transforma en `mov w12, w12`
y se conserva la estructura de imagen. El job Windows ARM64 lo exige en JUnit;
el run exact-main [`47593988252`](https://github.com/seifreed/r2morph/actions/runs/47593988252)
pasó los tres casos requeridos (NOP, StringObfuscation y RegisterSubstitution),
con cero fallos, errores u omisiones. El SHA-256 del JUnit es
`1a6e0ee72cbebb856a3fbd63a8cae4a02958b1dfae9ac67c4ee36758bcdf877c`. Pasaron
cuatro pruebas focalizadas locales; una quinta quedó omitida en macOS ARM porque
requiere ese runner nativo. Ruff, Black, mypy del test, el contrato de la matriz
y `support_matrix.py --check` pasaron. La matriz subió de 110/242 a 111/242
celdas no oficiales con evidencia. Esto acredita ese fixture, no paridad PE
general.

## Corrección — 2026-12-06

El decoder de memoria indexada de `CodeVirtualization` aceptaba desplazamientos
fuera del rango signed `disp32` aunque el encoder solo puede serializar valores
de `[-2^31, 2^31)`. Ahora los rechaza antes de clasificar la operación. Las
pruebas comprueban ambos límites admitidos y el primer valor no representable en
cada extremo. En Python 3.15.2 pasaron 1.810 pruebas unitarias de virtualización;
Ruff, Black y mypy del módulo también pasaron. El CI exact-main
[`47603096668`](https://github.com/seifreed/r2morph/actions/runs/47603096668)
pasó 24/24 jobs sobre `8f6d1e89`, descendiente de esta corrección; su job unitario
pasó, por lo que también quedó validado ese rechazo de desplazamientos fuera de
rango.

## Avance — 2026-12-06

El JUnit del run Windows `47590859406` mostró que APIHashing ya transformaba
los dos imports, pero el caller x64 compilado por defecto llamaba al thunk con
`E8`; por eso el smoke no cubría `FF 15` y fallaba su aserción de fixture. El
fixture PE x64 ahora declara `dllimport` y usa llamadas ensamblador que generan
`FF 15`; APIHashing consulta referencias tanto al thunk verificado como a la
entrada IAT directa. El smoke x86 conserva la llamada `E8` al thunk y ya no
afirma cubrir la forma indirecta. Pasaron 16 pruebas locales en Python 3.14,
incluidos ambos smokes MinGW/Wine, con código de salida 42. Aún falta una nueva
ejecución Windows exact-main para verificar el fixture y la paridad nativa; no
se afirma paridad PE general.

## Corrección — 2026-12-06

El job de tipos de `ff4ba896` detectó que un operando indirecto ausente podía
llegar a `int()`. El resolver ahora rechaza el puntero ausente antes de
convertirlo; una regresión verifica ese caso. `mypy r2morph/mutations/api_hashing.py`
pasó localmente, al igual que cinco pruebas focalizadas en Python 3.14 y Ruff,
Black y `git diff --check`. El pendiente de CI se resolvió en el run exact-main
[`47603096668`](https://github.com/seifreed/r2morph/actions/runs/47603096668):
su source `8f6d1e89` desciende de `ff4ba896`, y los jobs `typecheck` y `Unit Tests`
pasaron.

## Avance — 2026-12-06

El artefacto `windows-pe-preview-smoke-47587473803-1` mostró que los dos
smokes nativos PE APIHashing fallaban antes de mutar: radare2 devolvía un xref
`FF 25` al thunk indirecto, no una llamada parcheable (`FF 15` o `E8`). El x86
también conservaba el RVA de la IAT, cuyo destino requiere sumar la base de
imagen. El pase ahora reconoce thunks solo después de comprobar el destino del
salto indirecto; PE32+ acepta el tipo `irjmp` de radare2 y PE32 valida el thunk
analizado contra la dirección IAT absoluta. La prueba unitaria fija ambos
contratos y los smokes ajustan `arch=x86` para etiquetar correctamente sus
estadísticas. Pasaron 14 pruebas locales en Python 3.14, incluidos los dos
smokes MinGW/Wine con código de salida 42. Aún falta repetir el workflow en
Windows nativo; no se afirma que la corrección esté validada en Windows ni
paridad PE general.

## Avance — 2026-12-06

El artefacto Windows exact-main `47584496761` confirmó referencias válidas
(`xref_lookup: ok`) para `malloc/free`, pero el primer byte del call site era
`FF` y APIHashing solo aceptaba llamadas directas `E8`. El pase ahora reconoce
la forma x86/x86-64 `FF 15 disp32` y la sustituye por `E8 rel32; NOP`, ocupando
los mismos seis bytes. La revisión de la dirección de retorno detectó que ese
encoding habría cambiado el valor observado por la API; ahora usa un prefijo
CS seguido de `E8 rel32`, conservando también la dirección de retorno original.
Los opcodes distintos siguen rechazándose. Las pruebas unitarias verifican el
destino relativo y el tamaño conservado; los smoke PE ahora inspeccionan el
opcode y destino resultante y, en Windows, exigen que la fixture ejercite una
llamada IAT indirecta. Queda pendiente ejecutar de nuevo los dos smoke tests
Windows nativos; el run citado falló en x86-64 y dejó x86 omitido por
dependencia. No se afirma paridad PE general.

El resumen de opcodes rechazados ahora conserva dos bytes para el grupo `FF`,
lo que permite distinguir una llamada IAT de un salto indirecto sin registrar
la instrucción completa. La siguiente ejecución Windows debe confirmar por qué
el smoke todavía no parchea `malloc/free`.

El gate Windows ejecuta APIHashing x86 y x86-64 independientemente; un fallo en
una arquitectura ya no omite la otra prueba. El agregador sigue exigiendo que
ambas terminen correctamente.

## Avance — 2026-12-06

El diferencial Windows exact-main `47581465799` encontró imports PE reales,
pero ningún call site que APIHashing pudiera parchear en x86-64 ni x86. El
diagnóstico ahora incluye conteo de referencias, resumen de opcodes no
admitidos y estado del lookup; si radare2 falla, se registra solo el tipo de
excepción, nunca su texto. Esto distingue una tabla vacía de una consulta
fallida sin exponer datos de entrada. Los smoke tests nativos de APIHashing para
ambas arquitecturas quedan incluidos en el gate Windows habitual. La
validación exact-main de este cambio y la causa del fallo de parcheo siguen
pendientes; no se afirma paridad PE general.

La cobertura unitaria también verifica una referencia con opcode `FF`: la
operación se omite, el resumen cuenta el opcode y no incluye los bytes de la
instrucción. Así queda comprobado localmente el formato del diagnóstico que el
smoke Windows debe producir si encuentra llamadas indirectas.

## Avance — 2026-12-05

NOP insertion añade una celda experimental Mach-O i386 object-only. La fixture
fijada contiene un `mov eax, eax` redundante; el test define explícitamente la
función que `aa` no descubre, fuerza una sustitución NOP sencilla y comprueba
una mutación de código, tamaño y cabecera intactos y reapertura como Mach-O
i386. El test local pasó con radare2 6.2.6 y Python 3.14.10. El caso quedó
requerido en el job macOS ARM64 y el agregador de evidencia. No afirma imagen
ejecutable ni comportamiento runtime; la validación exact-main está pendiente.
La matriz pasa a 110/242 celdas no oficiales con evidencia (45,45 %), con 132
sin evidencia; el gate de paridad continúa abierto.

## Avance — 2026-12-05

NOP insertion añade una celda experimental Mach-O ARM32 basada en una única
fixture objeto ARMv7. El test crea explícitamente su función porque `aa` no la
descubre en este objeto, exige una mutación de código de 4 bytes, conserva
tamaño y cabecera, y vuelve a abrir el Mach-O. No afirma imagen ejecutable ni
comportamiento en runtime. El caso quedó requerido en el job y agregador de
macOS ARM64; su ejecución exact-main está pendiente. La matriz pasa a 109/242
celdas no oficiales con evidencia y el gate de paridad continúa abierto.

## Validación — 2026-12-05

Se añadió una regresión para llamadas directas cuyo contrato ABI no está
probado: el preflight registra dirección, tipo, capability y causa, informa un
error y no escribe bytes ni produce virtualización parcial. Es una garantía de
rechazo seguro; no añade soporte para llamadas al virtualizador.

## Validación — 2026-12-05

El job de Windows ARM64 ahora ejecuta la fixture PE ARM64 de StringObfuscation
además de NOP insertion. El test compara código de salida, stdout y stderr,
exige una mutación y la eliminación de la cadena; el workflow requiere ambos
casos en JUnit sin errores ni skips. El job nativo pasó en Windows ARM64 con
Python 3.15: dos casos, cero fallos, errores o skips. El
[manifiesto](docs/protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.json)
y el [JUnit](docs/protection-platform-windows-arm64-pe-mutations-2026-12-05-47574651833.xml)
fijan run, commit, job y hash del artefacto. La matriz conserva el mismo número
de celdas y agrega evidencia de ejecución para PE ARM64; el workflow global
seguía en curso al capturar este job. ARMNT y la paridad general siguen sin
validación nativa.

## Avance — 2026-12-05

ImportTableObfuscation en ELF x86-32 ya tenía descubrimiento `iij`, pero su
fixture anterior no lo ejercitaba. Una prueba nueva usa `puts@PLT` real, verifica
el stub y la llamada redirigida y compara original/mutado en Unicorn; ambos
registran `(42, ("puts",))`. La evidencia mejora la celda existente, sin sumar
una nueva ni afirmar paridad general ELF32.

## Avance — 2026-12-05

APIHashing para ELF x86-32 ahora descubre `puts@PLT` y su relocation
`R_386_JMP_SLOT` desde un ELF32 dinámico, sin metadatos de import simulados. La
prueba emula original y mutado en Unicorn, verifica la llamada importada y
conserva código de salida 42. El workflow exact-main de Linux x86-64 exige el
caso; es evidencia de una fixture, no paridad general ELF32.

## Avance — 2026-12-05

`ImportTableObfuscation` añade un preview Mach-O x86-64 que descubre el stub
dyld de `puts`, redirige una llamada a través de una cave ejecutable y conserva
stdout, stderr y código de salida bajo Rosetta. El gate de macOS x86-64 y el
agregador de evidencia exigen el caso. La matriz registra una celda más, 108/242
(44,63 %); no afirma soporte para otras arquitecturas Mach-O ni paridad general.

## Avance — 2026-12-05

APIHashing añade un preview PE x86 con imports reales `malloc/free`. En PE32,
radare2 entrega la RVA de la IAT pero no referencias directas; el pase localiza
el thunk `_malloc`/`_free` y exige que su salto indirecto apunte a
`ImageBase + IAT_RVA` antes de modificarlo. La fixture MinGW/Wine conserva el
código de salida 42 y valida checksum e integridad. El smoke Windows exact-main y
el agregador de evidencia exigen el caso. PE x86-64 sigue limitado a su fixture;
no se afirma paridad PE general. La matriz sube a 107/242 celdas no oficiales
(44,21 %), con 135 sin evidencia.

## Avance — 2026-12-05

APIHashing ahora resuelve el thunk de importación PE x86-64 desde la referencia
de la IAT y parchea las llamadas a ese thunk. La fixture MinGW usa imports reales
`malloc/free`, exige ambas transformaciones y conserva el código de salida 42
bajo Wine. El smoke Windows exact-main y el agregador de evidencia de plataforma
exigen el caso. No demuestra soporte para PE x86 ni paridad general. La matriz
sube a 106/242 celdas no oficiales con evidencia (43,8 %), con 136 sin evidencia;
la paridad general sigue abierta.

## Avance — 2026-12-05

APIHashing ahora declara el preview Mach-O x86-64, limitado a esa arquitectura.
Una fixture generada enlaza llamadas reales a `malloc` y `free`, verifica que
radare2 descubre los imports de dyld y sus referencias, exige ambos call sites
parcheados y compara el código de salida del binario original y el mutado. La
prueba completa pasó localmente bajo Rosetta en Apple Silicon; el gate exact-main
Intel macOS y el agregador de evidencia de plataforma exigen este caso. La CI
exact-main detectó que faltaba su correspondencia en el agregador; ya quedó
actualizada y probada localmente. No demuestra soporte Mach-O x86 ni paridad
general. La matriz registra 105/242 celdas no oficiales con evidencia (43,39 %),
una más que antes; el gate de paridad permanece abierto.

## Avance — 2026-12-05

El workflow adversarial limita el tiempo de conexión y descarga de Ghidra y
reintenta fallos transitorios de red. Conserva la verificación SHA-256 del
archivo fijado; una prueba de contrato verifica límites, reintentos y checksum.
Esto mejora la tolerancia del CI a resets de conexión, pero aún no valida una
nueva descarga ni cambia los resultados de la campaña en curso.

## Avance — 2026-12-05

La misma ejecución exacta validó 138 casos de preview en seis objetivos:
ELF ARM32, ARM64 y x86-32; macOS ARM64 y x86-64; y Windows PE. Los seis
agregados están completos, sin fallos, errores, skips ni casos requeridos
ausentes. El [manifiesto](docs/platform-differential-run-2026-12-05-47548016561.json),
el resumen agregado, los seis JUnit comprimidos y su
[prueba de integridad](tests/unit/test_published_platform_run_47548016561.py)
fijan conteos, hashes y código fuente. Son previews acotados, no paridad general:
la matriz sigue en 104/242 celdas no oficiales con evidencia y el gate de
paridad continúa abierto.

## Avance — 2026-12-05

La campaña diferencial exacta [`47548016561`](https://github.com/seifreed/r2morph/actions/runs/47548016561)
pasó 86/86 jobs sobre `9aadde615bc1a5bf71c6365b576ee10055c371d8`. Las matrices
Linux ELF x86-64 clasificaron 10.860 ejecuciones de los diez pases principales
y 13.032 de los doce extendidos, todas con evidencia completa y cero errores o
fallos semánticos; se aplicaron 3.510 y 3.409 mutaciones respectivamente. Las
omisiones (7.350 y 9.623) se registraron porque no había una función elegible.
El corpus de compatibilidad pasó 370 muestras y 2.220 mediciones de recuperación
estática con radare2. El [manifiesto](docs/differential-run-2026-12-05-47548016561.json),
los informes comprimidos y su [prueba de integridad](tests/unit/test_published_differential_run_47548016561.py)
fijan los hashes y el alcance. La madurez mantiene 22 bloqueos de comparabilidad
de decompiladores; la paridad multiplataforma y la resistencia publicable siguen
abiertas.

## Avance — 2026-12-05

`NopInsertion` ahora tiene un preview estructural PE ARMNT Thumb con una
instrucción redundante real (`mov r3, r3`). La prueba exige una única mutación,
un self-move como reemplazo, cambios limitados al código, cabecera y tamaño
intactos, cadena de datos preservada y reapertura con radare2. Pasó en Python
3.15.2/macOS ARM; la matriz sube de 103/242 a 104/242 celdas no oficiales con
evidencia (42,98 %), quedan 138 sin evidencia. No afirma ejecución nativa ARM32;
el gate general de paridad continúa abierto.

El CI exact-main de `05cc863a` detectó diferencias de base virtual de PE entre
macOS y Linux y de representación del desensamblado. Los tests ahora verifican
el registro de mutación y vuelven a leer los bytes escritos desde la dirección
registrada. Pasan localmente en Python 3.14 y 3.15. El CI exact-main para
`9bdaa53a` terminó 24/24 jobs: integración 1.607 passed, 149 skipped y 2
deselected; Python 3.15 y el smoke nativo Windows ARM64 pasaron. El gate general
de paridad sigue abierto (104/242); la ausencia de pruebas nativas ARM32 limita
la evidencia a estructura.

## Avance — 2026-12-05

El pase NOP ahora tiene un preview estructural PE ARM64 sobre la fixture ARM64
reproducible: sustituye una instrucción ARM64 de forma semánticamente neutra,
conserva cabecera y tamaño, cambia `.text` y radare2 vuelve a abrir la imagen.
Pasó localmente en Python 3.15.2/macOS ARM. La fixture está diseñada para
devolver 42; un job
dedicado Windows ARM64 exige el mismo código de salida tras mutar. Hasta que CI
lo ejecute, la evidencia sigue siendo estructural. En ese avance la matriz subió
a 103/242 celdas no oficiales (42,56 %), con 139 sin evidencia; paridad continuó
abierta.

El smoke nativo Windows ARM64 pasó en el job
[`47537082350`](https://github.com/seifreed/r2morph/actions/runs/47537082350/job/145726939565)
para el source `055961c7`: Python 3.15 x64, radare2 y el paquete se instalaron,
y el binario original y el mutado conservaron el código de salida 42. El job
añadió publicación JUnit y volvió a pasar en source `21249cae` en la ejecución
[`47538242193`](https://github.com/seifreed/r2morph/actions/runs/47538242193/job/145730523501).
El artefacto registra una prueba, cero fallos, cero errores y cero skips; su
hash y el del XML están fijados en
[`protection-platform-windows-arm64-nop-2026-12-05-47538242193.json`](docs/protection-platform-windows-arm64-nop-2026-12-05-47538242193.json).
La primera ejecución global detectó un fallo de formato Black en un test de
contrato; se corrigió en `21249cae`. La CI global de ese commit se canceló al
publicar este manifiesto, por lo que la validación completa del estado actual
queda pendiente. El resultado acotado no cierra paridad.

## Validación — 2026-12-05

La CI de `bab74cf2` detectó dos tests de contrato desactualizados: PE ARM y
Mach-O ARM/x86 ya no son targets con cero evidencia. El contrato ahora enumera
los once targets con previews y prueba el rechazo eliminando una evidencia
existente. Las tres pruebas afectadas pasan localmente en Python 3.15.2; queda
pendiente la nueva CI exact-main.

## Avance — 2026-12-05

`StringObfuscation` añade dos previews estructurales Mach-O de 32 bits: i386 y
ARMv7. Las pruebas mutan una cadena no referenciada de objetos Mach-O reales,
conservan cabecera, código y tamaño, y reabren cada objeto con radare2. Pasaron
en Python 3.15.2/macOS ARM. El linker disponible no genera ejecutables Mach-O
de 32 bits; estos fixtures no prueban ejecución ni soporte de ejecutables. La
matriz queda en 102/242 celdas no oficiales con evidencia (42,15 %), con 140
sin evidencia; el gate de paridad sigue abierto.

## Avance — 2026-12-05

`StringObfuscation` añade evidencia PE ARM64 y ARMNT Thumb con fixtures ARM
reproducibles. Las pruebas estructurales exigen mutar un `.rdata` no referenciado,
conservar cabecera, código `.text` y tamaño, y reabrir el binario con radare2.
Ambas pasaron en Python 3.15.2/macOS ARM. No afirman ejecución nativa Windows
ARM. La matriz sube a 100/242 celdas no oficiales con evidencia (41,32 %),
quedan 142 sin evidencia y el gate general de paridad continúa abierto.

## Avance — 2026-12-05

Amplío el contrato de Python a `>=3.12,<3.16`, añado el classifier 3.15 y
extiendo la matriz cross-platform de CI a Python 3.15. En Python 3.15.2 pasan
la instalación editable, el build e instalación de wheel, el CLI y los 6.157
tests unitarios. El primer CI detectó que Triton no ofrece wheel cp315; los
extras de desarrollo lo omiten explícitamente en Python 3.15. También evito
ejecutar pytest si falla antes la instalación de dependencias. Los cuatro jobs
de Python 3.15 de la ejecución exact-main
[`47528985104`](https://github.com/seifreed/r2morph/actions/runs/47528985104)
pasaron en Ubuntu 24.04, Windows, macOS ARM y macOS Intel; también pasaron los
unit tests, el smoke de wheel, lint y typecheck. En macOS ARM con Python 3.15.2,
la integración no lenta terminó con 1.512 aprobadas, 237 omitidas y 2
deseleccionadas. Dos jobs de otras versiones de esa ejecución se cancelaron
cuando el avance documental siguiente se publicó; no eran jobs de Python 3.15.

## Avance — 2026-12-05

La CI exacta de `7e8be068` reveló dos aserciones de clustering obsoletas tras
variar los handlers: 1.600 tests pasaron y fallaron únicamente esas dos. El
selector adicional ahora usa un stream de seed independiente, conservando las
variantes previas; el reporte reproducible vuelve a registrar cero coincidencias
normalizadas, similitud media 0,653 y 328/2.295 comparaciones sobre 0,8. Esto
mantiene la medición dentro del contrato, pero no prueba resistencia general.

## Avance — 2026-12-05

Los handlers compartidos `vpush` y `vpop` ahora admiten una segunda forma de
actualizar el puntero de la pila virtual (`lea` frente a `add`/`sub`), elegida
por la personalidad del handler. La prueba unitaria fija ambas formas y el
dispatch común. Es diversidad estructural de implementación; no demuestra por
sí sola resistencia general ni cierra el gate de resultados publicables.

## Avance — 2026-12-05

El scheme del intérprete ahora elige cuatro formas de dispatch combinando
decodificación threaded o central con transferencia `jmp` o stack-return. La
prueba estructural recorre 64 seeds y verifica las cuatro formas; el reporte
reproducible de diez seeds registra las cuatro, cero handlers idénticos
normalizados y similitud media 0,653 (328/2.295 comparaciones sobre 0,8). Esta
diversificación acotada no demuestra resistencia general: el gate de resistencia
publicable permanece abierto.

## Avance — 2026-12-05

Reproduje la instalación editable en Python 3.14.10/macOS ARM64. El wheel
editable se instala correctamente; el fallo posterior al importar Keystone era
la ruta de `libkeystone.dylib`, no incompatibilidad con Python 3.14. Con
`DYLD_LIBRARY_PATH=/opt/homebrew/opt/keystone/lib` importan `r2morph` y
Keystone 0.9.2, y `r2morph --help` termina correctamente. README ahora explica
la dependencia nativa y el mismo ajuste que ya realiza CI en macOS.

## Avance — 2026-12-05

La revisión automática [`47519049794`](https://github.com/seifreed/r2morph/actions/runs/47519049794)
pasó 27/27 comprobaciones sobre `09070fbe`, incluida la campaña fuzz de 64
casos. El reporte queda fijado por SHA-256 y actualizado como revisión vigente.
Conserva `human_signoff: not-attested`: la aprobación humana del commit anterior
no cubre los cambios de VM posteriores y la decisión de release sigue bloqueada.

## Avance — 2026-12-05

La campaña [`47517834043`](https://github.com/seifreed/r2morph/actions/runs/47517834043)
ejecutó 5.000 casos deterministas en Ubuntu, macOS y Windows: 150.471
ejecuciones de parser, VM, relocations, ensamblado y reescritura, sin fallos.
Los tres informes comprimidos se verifican por SHA-256 en una prueba publicada
y la revisión automática usa este resumen. Es evidencia acotada de robustez;
no demuestra equivalencia para entradas arbitrarias ni resistencia general.

## Avance — 2026-12-05

La importación del contrato de release ya no carga el campaign de fuzzing ni
Keystone por adelantado. La revisión independiente sigue cargándolo al ejecutar
los 64 casos, por lo que su cobertura y comportamiento no cambian. Una prueba
en proceso aislado bloquea deliberadamente Keystone y comprueba que el gate se
puede importar; esto evita que la disponibilidad de la biblioteca nativa rompa
validaciones que no ejecutan fuzzing.

## Avance — 2026-12-05

La fusión del [reporte adversarial con replay de IDA](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-merged.json.gz)
con la [madurez diferencial de origen](docs/maturity-evidence-differential-2026-12-05-47483552811.json)
reduce de 22 a cero los bloqueos de comparabilidad del decompilador: los 22
pases tienen mediciones completas de radare2, angr y Ghidra. IDA terminó el
análisis de los 7.964 pares y aporta comparación de pares aplicados en 21/22
pases; en `BlockReordering`, nueve de 14 pares aplicados tienen pseudocódigo en
ambos binarios y cinco no.
La [salida fusionada](docs/maturity-evidence-adversarial-2026-12-05-47486594794.json)
incluye hashes de las entradas; la prueba de integridad la recalcula mediante
el agregador del proyecto. Esto demuestra comparabilidad de los tres analizadores
requeridos en el corpus medido, no resistencia general. `cross_platform_parity` y
`published_resistance_results` permanecen abiertos; Binary Ninja es opcional.

## Avance — 2026-12-05

La campaña adversarial [`47486594794`](https://github.com/seifreed/r2morph/actions/runs/47486594794)
terminó 33/33 jobs sobre el código fuente `30f7925f`, con 362 fixtures y 7.964
pares de pase. El replay local de IDA Pro 9.5 cubrió los 2.376 binarios únicos
verificados por SHA-256: 2.367 produjeron pseudocódigo y nueve no, sin errores
de análisis ni decompilación. Treinta y nueve primeros intentos alcanzaron el
límite de 60 s y terminaron al reintentar con 180 s. El [reporte](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards.json),
[bundle de informes y manifests](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-inputs.tar.gz),
[reporte consolidado](docs/protection-adversarial-idat-replay-2026-12-05-47486594794-all-shards-merged.json.gz)
y [prueba de integridad](tests/unit/test_published_ida_replay_47486594794_all_shards.py)
fijan el alcance y los hashes. Binary Ninja es opcional. Esta evidencia acotada
no cierra resistencia general ni paridad multiplataforma.

## Avance — 2026-12-05

ImportTableObfuscation corrige el descubrimiento de los thunks de importación PE:
x86-64 resuelve el salto indirecto hacia la IAT y x86 localiza la función thunk
`FF 25` cuyo nombre coincide con el símbolo. Dos fixtures MinGW ejecutadas bajo
Wine exigen una mutación y comparan código de salida, stdout y stderr antes y
después; ambas pasan localmente. README, madurez, matriz y contratos de evidencia
registran previews PE acotados, sin afirmar paridad general. Los gates de CI
Windows nativo y el agregador de plataforma ahora exigen ambos casos; su resultado
La primera ejecución, [`47459838040`](https://github.com/seifreed/r2morph/actions/runs/47459838040),
ejecutó ambos smokes nativos, pero detectó una lista cerrada obsoleta en el
contrato unitario y un gate que omitía PolymorphicEngine x86-64 y duplicaba
ImportObfuscation x86. Corregí el contrato para exigir cada resultado una sola vez
y el gate para comprobar las cuatro salidas. El commit `6beecab2` pasó los 19 jobs
de CI exact-main [`47461588512`](https://github.com/seifreed/r2morph/actions/runs/47461588512),
incluidos los dos smokes PE nativos y el gate agregado; la integración terminó con
1.602 pruebas aprobadas, 147 omitidas y 2 deseleccionadas. La matriz queda en
98/242 celdas no oficiales con evidencia y 144 sin evidencia; la paridad general
multiplataforma y los resultados de resistencia siguen abiertos.

PolymorphicEngine suma un preview acotado para PE x86-64. La fixture MinGW
ejecutada con Wine exige que el perfil de una sola etapa aplique una mutación,
repara y valida el checksum/estructura PE, y conserva código de salida y stdout.
Windows exact-main CI y el agregador de evidencia de plataforma exigen este
caso; la matriz pasa a 95/242 celdas no oficiales con evidencia (147 sin ella).
README y madurez documentan que esta evidencia no prueba el perfil multi-stage
ni la paridad general de PE. La fixture también pasó en Windows nativo; el CI
exact-main [`47447307651`](https://github.com/seifreed/r2morph/actions/runs/47447307651)
terminó 19/19 jobs en `cad83f7b`, con cero fallos. El criterio general de
paridad multiplataforma sigue abierto.

La misma composición mínima de PolymorphicEngine suma un preview PE x86. El
fixture MinGW i686 exige una mutación, repara y valida la imagen PE y mantiene
código de salida y stdout bajo Wine. CI Windows y la evidencia diferencial
exigen el caso; la matriz pasa a 96/242 celdas no oficiales con evidencia (146
sin ella). La comprobación local bajo Wine y el smoke Windows nativo pasaron; el
CI exact-main [`47451029982`](https://github.com/seifreed/r2morph/actions/runs/47451029982)
terminó 19/19 jobs en `921ac648`, con el gate agregado PE verde. El alcance se
limita a ese pase y fixture; el criterio general de paridad continúa abierto.

ImportTableObfuscation añade un preview ELF x86-64 que usa un binario dinámico
real: descubre `puts`, redirige su llamada mediante un stub en una cueva
ejecutable y compara código de salida, stdout y stderr. El contrato de
composición wheel-gated exige la prueba y la matriz/madurez delimitan la celda
como evidencia de un solo fixture. La validación nativa queda pendiente del
CI exact-main; no demuestra cobertura de otros imports ni paridad general.

La campaña diferencial exacta del commit `30f7925f` completó 86/86 jobs en
[`47483552811`](https://github.com/seifreed/r2morph/actions/runs/47483552811).
Las matrices core y extendida de Linux ELF x86-64 registraron evidencia completa
para 10.860 y 13.032 ejecuciones, sin errores ni fallos semánticos; 6.919
transformaciones se aplicaron y las demás fueron omitidas. Seis previews de
plataforma completaron 138 casos sin fallos, errores ni skips; el corpus público
completó 370 muestras y 2.220 mediciones de recuperación estática sin fallos.
El CI exact-main del mismo commit pasó 19/19 jobs en
[`47467099240`](https://github.com/seifreed/r2morph/actions/runs/47467099240).
El [manifiesto con hashes](docs/differential-run-2026-12-05-47483552811.json)
y su [prueba de integridad](tests/unit/test_published_differential_run_47483552811.py)
fijan los artefactos. Las matrices principales cubren Linux ELF x86-64; los
otros destinos son previews acotados, hay 22 bloqueos de madurez de decompilador
y las omisiones no cuentan como transformaciones. Esta campaña no cierra
paridad multiplataforma ni resistencia general.

## Avance — 2026-12-04

Los cuatro manifests hash-pinned de auditorías históricas se conservan ahora
con sufijo `.requirements.snapshot`, no como archivos instalables `.txt`. Sus
bytes y hashes permanecen intactos; se actualizan las rutas de los reportes y
readiness para que Dependency Graph no los trate como dependencias activas.

El CI exact-main [`47442657029`](https://github.com/seifreed/r2morph/actions/runs/47442657029)
detectó que el contrato de cobertura Mach-O x86-64 no incluía los tres pases
añadidos recientemente: FunctionOutlining, CodeMobility y PolymorphicEngine.
Los cuatro fallos Linux/Unit Tests comparten esa única aserción obsoleta; al
actualizar la lista, la suite dirigida pasó 19/19 en Python 3.14. El CI de la
corrección queda pendiente de ejecutar en `main`.

FunctionOutlining añade un preview Mach-O x86-64: una fixture con Rosetta o
macOS Intel exige una reubicación real, firma ad-hoc y compara código de salida,
stdout y stderr antes y después. El job diferencial Intel exige el caso y la
matriz/README limitan la afirmación a ese preview. El resultado no
demuestra paridad general Mach-O.

CodeMobility añade un preview Mach-O x86-64 con la misma fixture nativa: exige
al menos un bloque movido, firma ad-hoc y compara código de salida, stdout y
stderr. El job Intel la exige; la matriz y README la identifican como preview
acotado, sin reclamar soporte Mach-O general.

PolymorphicEngine añade una prueba Mach-O x86-64 de tres iteraciones con el
perfil multi-stage predeterminado (sin virtualización, movilidad ni outlining).
Exige una mutación, firma ad-hoc y paridad de salida; es un preview de esa
configuración, no evidencia general del motor ni de otros formatos.

`SelfModifyingCode` ahora genera un stub Linux i386 (`int 0x80`/`mprotect`)
además del stub x86-64. La prueba nativa de ELF x86-32 usa una función recta de
16 bytes, un código-cueva ejecutable y compara salida y código de retorno antes
y después de transformar. El workflow diferencial y el agregador de evidencia
exigen este caso y la matriz lo registra como soporte experimental acotado. El
CI exact-main [`47346426795`](https://github.com/seifreed/r2morph/actions/runs/47346426795)
pasó 19/19 jobs sobre `f15edc7e`; su integración Linux registró el smoke nativo
como aprobado y terminó con 1.600 tests aprobados, 140 omitidos y 2
deseleccionados. Es evidencia de un fixture, no de paridad x86-32 general. La
campaña adversarial [`47372144101`](https://github.com/seifreed/r2morph/actions/runs/47372144101)
completó 33/33 jobs sobre el mismo código (`f15edc7e`): 362 fixtures y 7.964
pares de pase. Siete de los ocho analizadores requeridos completaron todas las
filas sin errores; IDA Pro no estaba disponible en CI. Su replay local completó
los 7.964 pares tras analizar 2.376 binarios únicos verificados por SHA-256;
2.367 produjeron pseudocódigo y nueve no, sin errores de análisis o
decompilación. Tres binarios agotaron tres intentos de 60 s cada uno y
completaron con un límite de 180 s.
El [reporte](docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards.json),
[bundle de informes y manifiestos](docs/protection-adversarial-idat-replay-2026-12-04-47372144101-all-shards-inputs.tar.gz)
y [prueba de integridad](tests/unit/test_published_ida_replay_47372144101_all_shards.py)
fijan esta evidencia. El CI exact-main del commit documental `8f3011d7`
[`47429093321`](https://github.com/seifreed/r2morph/actions/runs/47429093321)
pasó 19/19 jobs. Binary Ninja sigue siendo opcional. Esta campaña no demuestra
resistencia general. La paridad multiplataforma y los resultados publicables de
resistencia siguen abiertos.

También añadí una prueba nativa Linux dedicada para el stub x86-64. Verifica
una mutación aplicada, la descodificación al entrar en la función y el mismo
código de salida 42. La prueba pasó en el CI exact-main
[`47383899365`](https://github.com/seifreed/r2morph/actions/runs/47383899365),
que completó sus 19 jobs sobre `50a8c8bb`, incluida la suite de integración.
El resultado acredita el workflow y este fixture; no demuestra paridad general.

El commit `04319bdb` pasó los 19 jobs del CI exact-main
[`47334588223`](https://github.com/seifreed/r2morph/actions/runs/47334588223).
La paridad multiplataforma y los resultados publicables de resistencia siguen
abiertos; este CI no cambia esos criterios.

La campaña de fuzz reproducible [`47337783207`](https://github.com/seifreed/r2morph/actions/runs/47337783207)
pasó en macOS 15, Windows y Ubuntu sobre `04319bdb`: 5.000 casos por plataforma,
150.471 ejecuciones de objetivos y cero fallos. Los tres informes y sus hashes
se conservan en `docs/continuous-fuzz-2026-12-04-47337783207-summary.json`; esta
evidencia acotada no demuestra equivalencia para entradas arbitrarias ni
resistencia general.

La revisión automatizada ya consume estos tres informes hash-bound en vez del
reporte histórico de 50.000 ejecuciones. Sus 27 chequeos pasan con 150.471
ejecuciones verificadas; la decisión de release sigue bloqueada porque la
aprobación humana registrada no corresponde al árbol de código actual. El
snapshot regenerado está en `docs/independent-review-current.json`.

El CI exact-main [`47275904755`](https://github.com/seifreed/r2morph/actions/runs/47275904755)
pasó 18/19 jobs. El job de integración falló antes de instalar dependencias:
`ubuntu-latest` resolvió a Ubuntu 26.04 y la descarga de 90,5 MB del toolchain
cruzado agotó el límite de 15 minutos. El job queda fijado a Ubuntu 24.04, como
la matriz Linux estable, y amplía solo esa instalación a 30 minutos. Una prueba
de contrato mantiene ambos ajustes. El reintento exact-main
[`47279772358`](https://github.com/seifreed/r2morph/actions/runs/47279772358)
pasó 19/19 jobs sobre `5c8f0ca2`; el fallo ambiental no se cuenta como una suite
de integración ejecutada.

El merger de replay ahora admite fixtures con el mismo SHA-256 de original y
propaga una medición solo a las filas que también coinciden en pase y hash
protegido. La regresión reproduce dos fixtures con bytes originales idénticos.

La campaña adversarial [`47275215587`](https://github.com/seifreed/r2morph/actions/runs/47275215587)
completó 33/33 jobs sobre `50296708`: 7.964/7.964 filas de ocho analizadores
requeridos y cero errores. IDA Pro 9.5 completó localmente los mismos 7.964
pares tras analizar 2.376 binarios hash-verificados; 2.367 produjeron
pseudocódigo y nueve no, sin errores de análisis o decompilación. Los 37 hashes
que agotaron el timeout inicial se completaron en un reintento con límite de
180 segundos. Hubo 2.371 transformaciones aplicadas (29,77 %). El resultado no
cierra resistencia general ni paridad multiplataforma. Binary Ninja sigue
opcional y no bloquea ningún criterio.

La campaña diferencial [`47258246671`](https://github.com/seifreed/r2morph/actions/runs/47258246671)
registró en un shard un timeout de 10 segundos ejecutando `clang --version`
durante la preparación del corpus, no durante una transformación. El workflow
ahora parchea de forma reproducible el script fijado del corpus para permitir
hasta 60 segundos en ese sondeo, con una prueba de contrato y comprobación de
aplicación contra la fuente exacta. La nueva campaña [`47260193614`](https://github.com/seifreed/r2morph/actions/runs/47260193614)
completó 86/86 jobs, con éxito en los agregadores de campaña y plataformas.
La validación de corpus público de esa campaña ya pasó en los cuatro shards:
370/370 muestras sobre seis pases, cero fallos diferenciales y 2.220/2.220
mediciones estáticas sin fallos. La matriz core Linux ELF x86-64 cubrió 10/10
pases y 10.860 ejecuciones (3.510 aplicadas, 7.350 omitidas); la extendida
cubrió 12/12 y 13.032 ejecuciones (3.409 aplicadas, 9.623 omitidas). Ambas
tuvieron 100 % de evidencia completa y cero errores o fallos semánticos. Los
seis previews de plataforma completaron 130 casos sin fallos, errores ni skips.
El artefacto consolidado y sus hashes están fijados en
`docs/differential-run-2026-12-04-47260193614.json`. El CI exact-main
[`47267580653`](https://github.com/seifreed/r2morph/actions/runs/47267580653)
pasó 19/19 jobs sobre `50296708` tras reintentar la instalación de paquetes que
había agotado el tiempo del mirror de Ubuntu. La paridad completa y los
resultados publicables de resistencia siguen abiertos: estos previews no
cubren las 242 celdas y las omisiones no cuentan como transformaciones.

FunctionOutlining suma celdas preview PE x86 y x86-64 con fixtures MinGW que
requieren reubicaciones reales y comparan código de salida y stdout al ejecutar
los binarios. Ambas validaciones locales pasaron bajo Wine; el smoke de Windows
queda configurado como evidencia obligatoria para el CI exact-main. README,
madurez, matriz y contrato de plataforma enumeran los casos sin afirmar soporte
general PE. La metadata del pase queda alineada con los dos targets probados.
El workflow diferencial de Windows ejecuta y exige ambas fixtures; una regresión
del contrato lo verifica. El job nativo exact-main [`47258246671`](https://github.com/seifreed/r2morph/actions/runs/47258246671)
pasó 40/40 casos PE, cero fallos, errores u omisiones, incluidos ambos pases.
La matriz no oficial llega a 90/242 celdas (37,19 %), con 152 sin evidencia; el
objetivo Linux ELF x86-64 no cambia.

## Estado actual — 2026-12-04

APIHashing ya no declara PE como formato compatible: su implementación parchea
llamadas `rel32` a entradas PLT de ELF y no contempla los thunks de importación
PE. Se añade una regresión del contrato de soporte y se actualiza la descripción
del pase; la matriz de evidencia, que ya limitaba el pase a ELF x86/x86-64, no
cambia. El mismo contrato limita CodeMobility a ELF/PE x86 y FunctionOutlining
a ELF x86, en línea con sus trampolines x86 y los destinos con evidencia.

El CI exact-main [`47215934675`](https://github.com/seifreed/r2morph/actions/runs/47215934675)
pasó 19/19 jobs sobre `88e6488c`. La campaña adversarial actual
[`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
completó 32 shards y el agregador (33/33 jobs). IDA Pro 9.5 reprodujo los
7.964 pares de pase sobre 2.376 binarios hash-verificados: 2.367 produjeron
pseudocódigo y nueve no, sin errores de análisis ni del decompilador; 7.937
pares tuvieron pseudocódigo en ambos binarios. El [reporte consolidado](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards.json),
el [bundle de informes y manifiestos](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-all-shards-inputs.tar.gz)
y su [prueba de integridad](tests/unit/test_published_ida_replay_47196628030_all_shards.py)
fijan esta evidencia. Los binarios se conservaron en los artefactos descargables
del workflow y se validaron por SHA-256 durante el replay; el bundle del repo
conserva los informes y manifiestos. El resultado es acotado y no cierra la
paridad multiplataforma ni la resistencia publicable. Binary Ninja es opcional
y no bloquea ningún criterio.

El commit documental `d8eae289` pasó después los 19/19 jobs del CI exact-main
[`47247996011`](https://github.com/seifreed/r2morph/actions/runs/47247996011),
incluida la matriz de sistemas operativos y Python 3.12–3.14.

## Historial — 2026-12-03

El CI exact-main [`47208470309`](https://github.com/seifreed/r2morph/actions/runs/47208470309)
pasó 19/19 jobs sobre `1dff57ae`. IDA Pro 9.5 reprodujo localmente el shard 14
de la campaña actual, sobre el código fuente `61bcc71f`: los 242 pares se
midieron sobre 83 binarios únicos; IDA completó el análisis de los 83 y produjo
pseudocódigo para 82, sin errores del decompilador. Un binario protegido de
`elf_vm_incdecsynth_x86_64` tras `BlockReordering` no tuvo funciones ni
pseudocódigo en IDA. El benchmark archivado muestra exit code 42 idéntico bajo
Unicorn y pseudocódigo disponible en radare2, angr y Ghidra para ese par. El
[reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14.json),
[reporte bruto](docs/protection-adversarial-benchmark-shard14-2026-12-03-47196628030.json.gz)
y [manifiesto de replay](docs/protection-adversarial-idat-replay-2026-12-03-47196628030-shard14-manifest.json)
fijan artefactos, hashes, fuente y limitación. Este replay parcial no cierra
`published_resistance_results`; la campaña completa sigue en curso.

El CI exact-main [`47203350515`](https://github.com/seifreed/r2morph/actions/runs/47203350515)
pasó 19/19 jobs sobre `e037813d`, sin fallos ni omisiones. La campaña
adversarial [`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
sigue en curso; aún no hay resultados finales de resistencia.

El CI exact-main [`47181418466`](https://github.com/seifreed/r2morph/actions/runs/47181418466)
pasó 19/19 jobs sobre `61bcc71f`. El commit documental `273bd147` también pasó
19/19 jobs en el CI exact-main
[`47194132213`](https://github.com/seifreed/r2morph/actions/runs/47194132213),
y `5d8a2e4a` pasó 19/19 en
[`47198490752`](https://github.com/seifreed/r2morph/actions/runs/47198490752).
En el diferencial exact-main
[`47181438712`](https://github.com/seifreed/r2morph/actions/runs/47181438712),
el agregador de plataformas terminó correctamente: 6/6 targets completos,
128 casos, 93 pares pase/plataforma completos y cero fallos, errores,
omisiones o casos requeridos ausentes. El smoke Windows PE confirmó los 38
casos, incluidos CodeMobility x86 y x86-64. El agregado VM también pasó:
1.005/1.005 fixtures en tres seeds, con cero divergencias, fallos o pares
ausentes bajo QEMU. El agregado de compatibilidad pública pasó 370 muestras en
seis pases y cuatro shards, sin fallos diferenciales ni de recuperación estática.
El workflow diferencial terminó 86/86 jobs correctamente. Los reportes
consolidados cubren 22 pases en 23.892 ejecuciones pase/seed clasificadas, con
evidencia completa y cero fallos semánticos, fallos de observabilidad de runtime
o errores. Se aplicó una transformación en 6.919 ejecuciones; 16.973 se
omitieron porque no había una función elegible. Son medidas acotadas del corpus,
no una garantía de resistencia ni de mutación en cada ejecución. La evidencia
no cubre las 242 celdas ni cierra la paridad general. La campaña adversarial
[`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
está en curso y aún no aporta resultados finales de resistencia.
Binary Ninja es opcional y no bloquea ningún criterio.

ControlFlowFlattening corrige el riesgo de red zone en x86-64: el dead code
dejaba de apilar/restaurar un registro y usa un `cmp reg, reg`, que modifica
solo flags; el pase ya omite el sitio si esos flags siguen vivos. Un preview
Mach-O x86-64 exige mutación real, firma ad-hoc y las mismas seis salidas. Se
añade al gate diferencial Intel exact-main. La matriz pasa a 88/242 celdas no
oficiales con evidencia y 154 sin ella. El smoke exact-main
[`47181438712`](https://github.com/seifreed/r2morph/actions/runs/47181438712)
confirmó el caso nativo Intel; el agregado acotado no afirma paridad completa.

La suite completa local expuso también que el contrato del smoke Windows
enumeraba 8 de los 11 casos existentes, y que el agregador repetía dos valores
x86 en lugar de exigir los resultados x86-64 de DataFlowMutation y
CodeMobility. Se sincronizan contrato y gate para cubrir los 11 casos sin
duplicar resultados. La suite unitaria completa pasa 6.115/6.115 pruebas en
Python 3.14.10; la prueba del contrato Windows pasa por separado. Los runs
[`47165378896`](https://github.com/seifreed/r2morph/actions/runs/47165378896)
y
[`47165660707`](https://github.com/seifreed/r2morph/actions/runs/47165660707)
del avance anterior `d5ebb418` quedaron cancelados al publicar commits nuevos.
La validación exact-main actual `47181418466` pasó 19/19 jobs.

El run diferencial Windows anterior falló en CFF PE x86 porque la fixture
dependía del padding accidental del compilador y no insertó ningún predicado.
Las fixtures x86/x86-64 ahora incluyen 16 NOP dentro de la función transformada
y exigen `opaque_predicates_added > 0`; ambos previews pasan localmente bajo
Wine con las seis salidas intactas. El smoke Windows nativo del run exact-main
`47181438712` confirmó ambos fixtures dentro de los 38 casos requeridos.

El run exact-main `47167673261` confirmó que en Windows los candidatos del CRT
pueden quedar por delante de `transform`: el límite de cinco funciones no
llegaba al NOP sled de la fixture x86. La prueba ahora permite examinar hasta
128 candidatos; ambos previews PE pasan localmente bajo Wine. El run fallido
queda registrado como evidencia de la causa y hace falta repetir CI/diferencial
con este ajuste para obtener validación nativa.

El CI exact-main `47169963782` pasó 19/19 jobs en `97de3995`, y el diferencial
PE Windows pasó 36 pruebas, incluidas CFF x86/x86-64. El agregador de evidencia
multiplataforma del run `47170047014` detectó que el smoke omitía los casos de
CodeMobility x86/x86-64 aunque la matriz los exigía. Se añaden al smoke y su
validador; el agregado incompleto no cuenta como paridad cerrada y el diferencial
debe repetirse en el nuevo commit.

**Resumen vigente:** el CI exact-main pasó 19/19 jobs sobre `5d8a2e4a`, y el
agregado diferencial de plataformas pasó en los seis targets configurados,
sobre el código `61bcc71f`. La
matriz declarada contiene 22/22 celdas oficiales y 88/242 celdas no oficiales
con evidencia; 154 combinaciones no oficiales siguen sin evidencia. El
diferencial completó 86/86 jobs.
Los criterios de paridad multiplataforma completa y resistencia publicable
siguen abiertos; la campaña
[`47196628030`](https://github.com/seifreed/r2morph/actions/runs/47196628030)
está en curso y todavía no aporta resultados finales. La campaña anterior
[`47152302153`](https://github.com/seifreed/r2morph/actions/runs/47152302153)
apunta a `0fe31f7b`, anterior al código actual, por lo que no sirve como
evidencia final de resistencia. Binary Ninja es opcional.

OpaquePredicates añade un preview Mach-O x86-64: la fixture mantiene una cueva
de código local no exportada, aplica una mutación real, firma ad-hoc el binario
y preserva seis salidas. El test pasó localmente sobre macOS ARM64 usando
Rosetta; el agregado diferencial exact-main confirmó la ejecución nativa Intel.
La matriz queda en 87/242 celdas no oficiales con evidencia y 155 sin soporte
declarado o evidencia; no implica paridad Mach-O general.

CodeMobility suma previews PE x86 y x86-64 con cuevas NOP respaldadas en el
archivo: cada fixture exige un movimiento real y compara exit status y stdout
bajo Wine; en Windows nativo también compara stderr, que no se usa bajo Wine
porque incluye diagnósticos del host. El buscador de cuevas ya
limita el escaneo al tramo simultáneamente respaldado en disco y mapeado en
memoria, evitando que el padding virtual no presente en el archivo corrompa la
salida. Un primer smoke PE x86 reprodujo ese fallo antes de corregirlo; la nueva
regresión unitaria cubre el límite raw/vsize. La matriz pasa a 82/242 celdas no
oficiales con evidencia, 160 siguen sin reclamar. Los gates de paridad
multiplataforma y resistencia publicable continúan abiertos.

OpaquePredicates suma un preview PE x86 con fixture MinGW: exige una inserción
real, repara el checksum y preserva exit status y salida para seis entradas bajo
Wine. El smoke Windows compara también stderr. El caso pasó localmente bajo Wine
y el smoke Windows nativo del run
[`47148313016`](https://github.com/seifreed/r2morph/actions/runs/47148313016)
pasó sobre `5cc98a60`; la cancelación posterior del run no invalida ese job.
La matriz sube a 83/242 celdas no oficiales
con evidencia; 159 siguen sin reclamar. No establece paridad PE general ni PE
x86-64.

ControlFlowFlattening suma previews PE x86 y x86-64 con fixtures MinGW: ambas
aplican mutaciones reales y conservan exit status y salida para seis entradas
bajo Wine; el workflow exige los dos casos en Windows nativo. Las pruebas
locales pasaron y la matriz pasa a 85/242 evidencias no oficiales; quedan 157
sin reclamar. La validación Windows exact-main está pendiente.

OpaquePredicates añade también PE x86-64 usando la fixture MinGW de seis
entradas; el pase aplicó mutaciones reales, reparó el checksum y preservó la
salida bajo Wine. El smoke Windows nativo y el diferencial exact-main exigen
este caso. La matriz sube a 86/242 evidencias no oficiales, con 156 celdas aún
sin reclamar; la validación nativa está pendiente.

El pase `SelfModifyingCode` restringe ahora su soporte declarado y su preflight
a ELF64 x86-64 Linux fijo: el stub usa registros x86-64 y el syscall Linux
`mprotect`, por lo que PE, Mach-O, x86-32 y ejecutables PIE quedan rechazados.
La prueba unitaria cubre tanto la metadata del objetivo como el rechazo de un
PE; es una corrección de alcance seguro, no evidencia nueva de paridad.

El ledger de readiness marca completado el criterio de cobertura de analizadores;
siguen abiertos únicamente la paridad multiplataforma y los resultados
publicables de resistencia. Binary Ninja es opcional y no constituye un bloqueo.
El CI exact-main [`47096882224`](https://github.com/seifreed/r2morph/actions/runs/47096882224)
pasó 19/19 jobs sobre `906279d1df47da76ce699a5affbf6d084f4a9723`, sin fallos
ni omisiones. La suite unitaria local de Python 3.14 pasó 6.098 tests y también
pasaron el contrato de release y `support_matrix --check`. La campaña adversarial
[`47097582326`](https://github.com/seifreed/r2morph/actions/runs/47097582326)
completó 32/32 shards y el agregado sin fallos, pero sobre el commit anterior
`906279d1`; no acredita el código actual. IDA Pro no está disponible en CI y
Binary Ninja es opcional. IDA Pro 9.5 local reprodujo después el shard 7 desde sus
inputs hash-bound: 264/264 pares, 87 binarios únicos y pseudocódigo completado
en todos, con cero errores. El informe está en
`docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shard7.json`;
es cobertura complementaria de un shard, no evidencia final de la campaña.
IDA Pro reprodujo además los shards 1, 2, 3, 5 y 6: 1.320 pares y 422
binarios únicos; 421 produjeron pseudocódigo. Un binario protegido de
`elf_vm_flagsynth_x86_64` tras `BlockReordering` no tuvo funciones detectadas ni
pseudocódigo, sin errores del decompilador. El [reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-01-02-03-05-06.json)
y sus cinco manifiestos preservan el resultado y la limitación. Sumados al
shard 7, hay 1.584 pares y 509 binarios únicos; un caso no produjo pseudocódigo.
Binary Ninja sigue siendo opcional: no se solicitará ni bloqueará cambios.
IDA Pro reprodujo además los shards 0 y 9: 528/528 pares, 170 binarios únicos,
pseudocódigo en todos y cero errores. Entre los ocho shards locales (0, 1, 2,
3, 5, 6, 7 y 9), IDA analizó 638 binarios únicos y obtuvo pseudocódigo para
637; se conserva como limitación el único binario que no produjo pseudocódigo.
El [reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-00-09.json)
y sus dos manifiestos fijan esos resultados.
En el último sondeo válido de la campaña pública había 28/32 shards exitosos,
cero fallos y cuatro activos, sin shards en cola.
IDA Pro reprodujo además los shards 8, 17 y 18 de esa campaña: 748/748 pares,
259 binarios únicos con análisis y pseudocódigo, cero errores. Entre los once
shards reproducidos localmente (0, 1, 2, 3, 5, 6, 7, 8, 9, 17 y 18) se cubren
2.860 pares y 840 binarios únicos; el único resultado sin pseudocódigo sigue
siendo el binario protegido de `elf_vm_flagsynth_x86_64` del shard 1. El
[reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-08-17-18.json),
los tres manifiestos y una prueba de integridad fijan esta evidencia. La
campaña y los gates generales de paridad y resistencia siguen abiertos.
El replay IDA añadió también los shards 21 y 22: 484/484 pares, 159 binarios
únicos con pseudocódigo y cero errores. Entre los trece shards locales hay
3.344 pares y 999 binarios únicos; solo el caso ya documentado del shard 1 no
produjo pseudocódigo. El [reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-21-22.json),
sus manifiestos y la prueba de integridad preservan el lote. Quedan 19 shards
de esa campaña sin replay local.
El replay de los shards 4 y 23 añadió 506 pares y 180 binarios únicos: 179
produjeron pseudocódigo y uno protegido de `elf_vm_carry_rotate_x86_64` tras
`BlockReordering` no tuvo funciones detectadas ni pseudocódigo, sin errores del
decompilador. Entre los quince shards locales hay 3.850 pares y 1.136 binarios
únicos, con dos resultados sin pseudocódigo documentados. El [reporte
hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-04-23.json),
los manifiestos y su prueba preservan el resultado. Quedan 17 shards de esa
campaña sin replay local.
El replay de los shards 25 y 26 añadió 484 pares y 156 binarios únicos; todos
produjeron pseudocódigo y no hubo errores. Entre los diecisiete shards locales
hay 4.334 pares y 1.292 binarios únicos, con dos resultados sin pseudocódigo
documentados. El [reporte hash-bound](docs/protection-adversarial-idat-replay-2026-12-03-47097582326-shards-25-26.json),
los dos manifiestos y su prueba preservan el lote. Quince shards de esa campaña
siguen sin replay local.
Los diez avances previos ELF x86-32 llevaron la matriz de 69/242 a 78/242
celdas no oficiales con evidencia. Las previews de ImportTableObfuscation y
ControlFlowFlattening la sitúan ahora en 80/242; 162 siguen declaradas
`not-supported` (no son fallos de prueba, pero dejan incompletos los targets
para el gate de paridad). El job ELF x86-32 `47095563354` pasó los 21 casos
nativos/emulados que exige su validador, incluidos CFF e import obfuscation. El
job PE pasó 32/32 casos, incluidos ShortJumpPatching x86 y x86-64. La campaña
completa no ha terminado, así que los gates globales siguen abiertos.
FunctionOutlining ahora tiene una fixture ELF x86-32 con bloques condicionales;
reloca al menos un chunk a padding ejecutable y conserva la salida 42. La prueba
usa Unicorn localmente y requiere validación nativa exact-main Linux.
PolymorphicEngine suma una preview ELF x86-32: la fixture compleja habilita solo
la etapa InstructionSubstitution dentro del motor y conserva la salida 42 bajo
Unicorn. No acredita el perfil multi-etapa por defecto; requiere validación
nativa exact-main Linux.
ImportTableObfuscation añade una preview ELF x86-32 que redirige una llamada a
una función local por un stub de salto en una cueva ejecutable y conserva la
salida 42 bajo Unicorn. El job nativo exact-main Linux `47095563354` pasó la
prueba en 21/21 casos; la fixture proporciona metadatos de importación y no
valida el descubrimiento del cargador dinámico. El JUnit está fijado por SHA-256.
ControlFlowFlattening añade una preview ELF x86-32 que reescribe un tramo NOP
con flags muertos antes de una instrucción que establece flags, exige una
mutación real y conserva la salida 42 bajo Unicorn. El caso también pasó en el
job nativo exact-main Linux `47095563354`; la campaña global sigue en curso.
CodeMobility ahora tiene una fixture ELF x86-32 que exige mover un bloque a
padding ejecutable y conserva la salida 42. Localmente se ejecuta con Unicorn;
queda pendiente validarlo nativamente en el próximo CI exact-main Linux.
APIHashing ahora tiene un fixture de llamada indirecta por trampoline en ELF
x86-32: exige parchear una llamada a una API conocida y conserva la salida 42.
La fixture suministra los metadatos de importación; no cubre el descubrimiento
de imports del cargador dinámico. La ejecución local usa Unicorn; queda pendiente
su validación nativa exact-main Linux.
DataFlowMutation exige una mutación guiada por liveness y Unicorn conserva el
código de salida 42.
AntiDisassembly exige una inyección en padding NOP inalcanzable y conserva el
código de salida 42 bajo Unicorn. La matriz marca 22/22 celdas oficiales.
El CI exact-main `47055367166` validó nativamente DataFlowMutation,
AntiDisassembly y ShortJumpPatching ELF x86-32; el job de integración registró
1585 pasadas y 136 omitidas, pero falló StackStrings: no encontró la referencia.
El pase sumaba siempre el load bias; la causa probable es que radare2 devolvió
una dirección virtual ya relocalizada, aunque el log no capturó el valor exacto.
El pase ahora acepta direcciones de sección y direcciones virtuales absolutas.
Una prueba unitaria cubre ambos casos y la integración local con radare2 6.2.6
preservó el código bajo Unicorn. El CI exact-main
[`47058630623`](https://github.com/seifreed/r2morph/actions/runs/47058630623)
pasó los cuatro smokes ELF x86-32 en Linux con radare2 6.2.2; integración
terminó con 1585 pasadas, 137 omitidas y 2 deseleccionadas. El workflow completo
pasó 19/19 jobs.
La campaña exact-main [`47067725444`](https://github.com/seifreed/r2morph/actions/runs/47067725444)
encontró una regresión adicional: la expansión de `jrcxz` invertía el destino
tomado en un fixture optimizado GCC O3 (el original devolvía 24 y el mutado 20).
El pase ahora usa una rama local hacia un salto `rel32`, preservando también la
ruta de caída. Pruebas locales de ambos resultados de `rcx` y de PE x86/x86-64
bajo Wine pasan; la repetición del workflow con esta corrección queda pendiente.
La campaña anterior sigue siendo un artefacto histórico inválido para afirmar
resistencia general; la paridad multiplataforma y la resistencia publicable
siguen siendo los únicos gates abiertos.
OpaquePredicates añade un caso experimental ELF x86-32. El pase elige entre
registros temporales que el análisis de liveness considera muertos; esto evita
usar `edx` cuando está vivo como posible registro de retorno cdecl de 32 bits.
La fixture exige una mutación y conserva el código de salida 42 bajo Unicorn.
La prueba nativa de Linux queda exigida por el job de integración del próximo
CI exact-main; el job de integración de [`47065478767`](https://github.com/seifreed/r2morph/actions/runs/47065478767),
job 144111462422, ya pasó el caso nativo. El run completo falló por tres
aserciones de contratos de evidencia que ahora se actualizan; falta repetir el
workflow dedicado de paridad con los contratos corregidos. Este caso no
demuestra paridad general.
ShortJumpPatching exige una expansión real de `jecxz`, conserva los flags y el
código de salida 1. En el run anterior `47055367166`, los tres smokes nativos
pasaron; StackStrings fue el único fallo (1585 pasadas, 136 omitidas).
El run exact-main `47073736625` encontró que BlockReordering PE x86 podía mover
una función con una entrada de relocación base; el binario mutado terminó con
`0xC0000005` en Windows. El pase ahora omite funciones PE con relocaciones en
su rango y falla de forma cerrada si LIEF no puede inspeccionar el binario.
La prueba unitaria de rangos y el smoke PE x86 bajo Wine pasan localmente; la
validación nativa Windows exact-main de esta corrección sigue pendiente.
El Windows PE smoke del run `47076254746` ejecutó 31 casos sin fallos ni skips,
incluidos BlockReordering x86 y x86-64, pero su agregador rechazó el reporte por
esperar 32. El conteo ahora se deriva de la lista de casos requeridos, que
incluye ShortJumpPatching y la composición de pases, ya presentes en el JUnit.
El run exact-main `47077676577` pasó la validación y registró 31/31 casos nativos
sin fallos ni skips en Windows; el SHA-256 del JUnit es
`3d064faf59e97024d365c69985b0172fed1151a419b2578e078d60506dfb03a5`. La suite
unitaria de Python 3.14 encontró además una aserción de workflow que todavía
esperaba el literal `-ne 32`; el contrato se actualiza para comprobar el conteo
dinámico y los dos casos requeridos que faltaban. La campaña completa sigue
ejecutándose.
El JUnit, el digest del artefacto y la referencia al job se preservan ahora en
`docs/protection-platform-windows-pe-2026-12-03-47077676577.json`, con una prueba
de integridad. La campaña `47077676577` terminó fallida: el filtro pytest de
Windows repetía ShortJumpPatching x86-64 y excluía el caso x86 que exige el
agregador. El filtro ahora selecciona ambas variantes. La siguiente campaña
`47091938729` ejecutó 32 casos, pero el validador todavía esperaba 31 y omitía
ShortJumpPatching x86 de su lista requerida; esa lista y su contrato ahora
incluyen ambas variantes. Falta repetir la campaña exact-main. Esta muestra no
cierra la paridad multiplataforma. El CI `47086075952` también encontró que el contrato
del agregado ELF x86-32 no mapeaba las cuatro celdas experimentales recién
añadidas. El agregado ahora exige los casos APIHashing, CodeMobility,
FunctionOutlining y PolymorphicEngine; sus contratos locales pasan, pendiente
de repetir CI exact-main. La suite local completa reprodujo además una aserción
de perfil de madurez x86 que esperaba una sola celda; ahora espera las dos que
declara la matriz.
AntiDisassembly añade un preview Mach-O x86-64 con cueva NOP ejecutable; una
prueba local bajo Rosetta confirma mutación, firma ad-hoc y salida preservada.
El CI exact-main `47024898215` pasó 19/19 jobs; los tres smokes Intel de Python
3.12, 3.13 y 3.14 pasaron. El manifiesto con hashes está en
`docs/protection-platform-macho-x86-64-anti-disassembly-2026-12-03-47024898215.json`.
DataFlowMutation declara ahora soporte experimental Mach-O x86-64 con una
fixture nativa que exige una sustitución guiada por liveness y preserva el
resultado del proceso. El CI exact-main `47033979860` pasó 19/19 jobs; los
smokes Intel instalados pasaron en Python 3.12, 3.13 y 3.14. El manifiesto con
hashes está en
`docs/protection-platform-macho-x86-64-data-flow-2026-12-03-47033979860.json`.
Es una fixture acotada y no demuestra paridad general Mach-O.
DataFlowMutation amplía la cobertura preview a PE x86-64 y x86. Las fixtures
MinGW pasan bajo Wine, exigen una mutación guiada por liveness, reparan el
checksum y preservan la salida. El CI exact-main `47044781329` pasó 19/19 jobs;
el smoke nativo Windows incluye ambos casos DataFlow y el manifiesto con hashes
está en `docs/protection-platform-windows-pe-2026-12-03-47044781329.json`.
Son previews acotados y no demuestran paridad general PE.
El CI de `aad3baeb` detectó que faltaba el nombre del pase en el mapeo del
agregador y que el contrato del manifiesto AntiDisassembly comparaba fuentes
históricas con el árbol actual. Ambos contratos se corrigieron; pasan 215 pruebas
dirigidas locales y el CI exact-main `47033979860` del commit corregido pasó
19/19 jobs.
El smoke Windows de `47008912011` confirmó el rewrite PE x86, pero el binario
terminó con `0xC0000005`: el trampolín anterior sobrescribía el `push imm32`
con reubicación PE y ASLR ajustaba el desplazamiento del salto. El pase ahora
reemplaza solo el `call rel32`, entra al stub mediante otro `call rel32` y
retorna al cleanup original; así conserva intacto el operando reubicable. Pasan
las pruebas unitarias dirigidas, el smoke local bajo Wine y el smoke Windows
nativo. El run exact-main `47010994570`, en el commit `c4d291fe`, terminó con
19/19 jobs exitosos; los tres smokes PE nativos pasaron. Los JUnit y su
manifiesto con hashes están archivados en
`docs/protection-platform-windows-pe-2026-12-03-47010994570.json`. La prueba
del fixture ahora exige además el flag PE Dynamic Base para conservar cobertura
del escenario ASLR; exact-main CI `47015377046` en `862630d0` también pasó
19/19 jobs con esa aserción. La celda sigue siendo preview, no evidencia de
paridad general.
En CI, las tres pruebas PE nativas de `46957552125` agotaron sus límites de cinco
minutos sin generar JUnit; el agregador rechazó correctamente el job. Los pasos
volcarán el stack cada 60 segundos y desactivan la captura de pytest para que el
diagnóstico llegue al log antes del timeout. Este intento no cuenta como evidencia.
En `46967178276`, faulthandler localizó los tres bloqueos en `r2pipe.cmdj("ij")`
durante `Binary.open()`, antes del análisis. La fixture ahora ejecuta también una
consulta directa de radare2 con límite de 30 segundos, para distinguir si el
problema está en el proceso radare2 o en el transporte de r2pipe.
El run exact-main `46973521086` confirmó que la consulta directa de PE termina,
pero los tres smokes volvieron a agotar cinco minutos en la lectura de `ij` por
`r2pipe`; el agregador rechazó los resultados y no se registran como evidencia.
El primer ajuste con `BufferedReader.read1()` también agotó el timeout en el run
exact-main `46979555547`; los stacks situaron el bloqueo dentro de esa lectura.
El transporte ahora consulta `PeekNamedPipe` y lee solo los bytes disponibles,
con una prueba dirigida sobre una tubería real. La suite unitaria de Windows
pasó, pero los smokes nativos aún no: falta otro CI exact-main para validar el
uso de la API de Windows.
El stack de `46984229955` mostró que la espera consulta disponibilidad sin
recibir bytes; los dos métodos de lectura no son la causa. El smoke de ese
commit contrastaba aperturas PE con y sin `-w`, cada una en un subproceso con
límite de 15 segundos. Si fallaba la prueba base, los otros smokes se omitían,
pero el agregador mantenía el job fallido para evitar repetir 10 minutos de
timeouts por la misma causa.
El run exact-main `46989421689` pasó la suite de unidades Windows, pero ambas
aperturas PE acotadas (solo lectura y escritura) agotaron 15 segundos; el
agregador rechazó el job y omitió los smokes siguientes. En `46992040343`, el
stack persistido confirmó que el handshake de `r2pipe.open()` sí completa y
`_cmd_process` se bloquea después de enviar `ij`, esperando bytes que no llegan.
En `46993726372`, el stack se detuvo al enviar `?V`, el primer comando posterior
al arranque en Windows; no es un fallo exclusivo de `ij`. El subproceso directo
de `46996082645` devolvió únicamente bytes de control de terminal, no metadatos
PE; como la prueba envió los comandos en lote, no aísla el protocolo interactivo
y no se toma como diagnóstico concluyente. El nuevo probe compara las flags
predeterminadas con dimensiones de consola explícitas (`scr.cols`/`scr.rows`).
En `46998773916`, las dimensiones explícitas tampoco desbloquearon `r2pipe`.
El código de radare2 6.2.2 crea la consola antes de procesar `-q0` y consulta
el tamaño vía xterm cuando `TERM` anuncia xterm aunque stdout sea un pipe. La
fábrica `open_r2pipe` ahora fuerza `TERM=dumb` solo en el entorno del proceso
hijo de Windows y serializa temporalmente la apertura del `Popen` de r2pipe;
no modifica el entorno global y mantiene las aperturas internas seguras entre
hilos. El smoke nativo verifica el flujo real; aún falta su CI exact-main.
El run `47000580007` devolvió una respuesta JSON de `ij` en menos de un segundo,
pero el smoke siguió fallando al validar la información PE. El diagnóstico
ampliado de `dba80aa4` confirmó que `r2pipe` ya entrega la respuesta y el pase
llega a ejecutarse en Windows. `47003709405` mostró cinco strings omitidos;
`47004673413` precisó que ninguno coincidía con el literal objetivo, aunque el
literal existe en el archivo (offset 6216); `47006017950` lo situó dentro de
`.rdata`. La causa está en `find_printable_strings`: agrupaba strings separados
por NUL y el caller conservaba solo el primero. El helper ahora finaliza cada
string en su terminador y una prueba fija offsets y contenido de strings
adyacentes. El run `47007165939` ya encuentra 37 strings; el smoke solo examinaba
los primeros 32 por el límite predeterminado. La fixture ahora permite 64 para
alcanzar su literal después de las cadenas de runtime. `47008240371` confirma
que el literal se detecta en `0x404048`, pero no se hallaba la referencia: el
código sumaba siempre ImageBase aunque radare2 6.2.2 ya devuelve direcciones VA
en `iSj`. Ahora solo se suma cuando el valor parece RVA, con prueba unitaria de
ambas representaciones. La validación nativa Windows de este arreglo requiere
CI exact-main.
La cancelación del run `47001854731` dejó ejecutándose las tres matrices Windows
en su suite unitaria porque el paso usa `always()`. El workflow ahora usa
`!cancelled()`: mantiene la suite tras fallos previos, pero respeta la cancelación
explícita de runs obsoletos. El contrato de CI fija esa condición.
Para reducir el tiempo de diagnóstico, el smoke nativo Windows y su reporte JUnit
se ejecutan ahora antes de la suite unitaria de nueve minutos. La suite sigue
ejecutándose aunque fallen la instalación de MinGW o los smokes; un gate al final
del job conserva el rechazo de los casos nativos fallidos.
ShortJumpPatching ahora expande `loop*` y `jcxz`/`jecxz`/`jrcxz` con guardas
locales que conservan los flags originales; las pruebas ELF x86-64 ejecutadas
con Unicorn verifican `loope` y `jrcxz`. La cobertura sigue siendo experimental
y no amplía la compatibilidad declarada.
ShortJumpPatching añade una celda preview para PE x86-64: una fixture compilada
con MinGW pasa bajo Wine, exige la mutación, verifica el checksum y conserva el
código de salida al comprobar los flags. La celda PE x86 usa `jecxz` y también
pasó bajo Wine con reparación de checksum. El job Windows exige ambas pruebas;
queda pendiente la ejecución exact-main de ese job. La celda Mach-O x86-64 también
pasó localmente bajo Rosetta y el job macOS Intel ahora la exige.
PatternSubstitution añade una celda preview para PE x86: reescribe un idiom
`and reg, 0` por una secuencia equivalente que conserva las flags. La fixture
nativa pasó localmente bajo Wine y valida la integridad PE; el job Windows del
CI ahora la exige, pendiente de ejecutar en el commit que contiene el cambio.
BlockReordering añade una celda preview para PE x86: reordena bloques de una
función con ramas y conserva stdout/código de salida en nueve argumentos. La
prueba nativa bajo Wine pasó y valida integridad PE y que la mutación ocurrió;
el job Windows ahora exige ese caso, pendiente de CI exact-main.
PatternSubstitution añade una celda experimental para ELF x86-32. Una fixture
con `and reg, 0` requiere que el pase aplique la mutación y preserve el código
de salida; pasó localmente con Unicorn. El job Linux exact-main la ejecutará de
forma nativa y exige el caso.
La celda ELF x86-32 de DeadCodeInjection tiene prueba nativa y pasó en el job de
integración del CI exact-main [`46872663444`](https://github.com/seifreed/r2morph/actions/runs/46872663444);
su alcance se limita a sustituir padding NOP y preservar el resultado observable.
StackStrings incorpora una celda preview acotada para Mach-O x86-64. La prueba
reescribe una referencia RIP-relative única mediante una cueva ejecutable de
512 bytes, oculta el literal con XOR, verifica la firma ad-hoc y conserva stdout,
stderr y código de salida. Pasó localmente bajo Rosetta en Apple Silicon; el
smoke instalado de CI Intel pasó en el workflow exact-main
[`46900827109`, job macOS Intel Python 3.13](https://github.com/seifreed/r2morph/actions/runs/46900827109/job/143529778247).
Es una sola prueba y no demuestra paridad general en Mach-O.

StackStrings añade una celda preview para PE x86-64. La fixture construye el
texto en la pila con XOR y valida el argumento mediante una función local, sin
depender de imports o thunks externos. La prueba pasó localmente bajo Wine y
verifica el resultado nativo y que el literal está oculto. El job Windows
exact-main del workflow diferencial pasó los 23 casos, incluida esta prueba,
en [run 46915318697](https://github.com/seifreed/r2morph/actions/runs/46915318697/job/143581608636).
El JUnit y su SHA-256 están fijados en
`docs/protection-platform-windows-pe-2026-12-02-46915318697.*`. Este caso
acotado no demuestra paridad general en PE.
StackStrings añade una celda preview para PE x86 con referencia directa cdecl
`push`/`call` y limpieza de pila por el caller. La fixture nativa bajo Wine
requiere la mutación, verifica que el literal queda oculto, repara y valida el
checksum PE, y conserva el código de salida. El job Windows exige el caso; queda
pendiente validar ese workflow exact-main. La celda no demuestra paridad general.
AntiDisassembly añade una celda preview para PE x86: una fixture compilada con
MinGW verifica que el pase reemplaza padding NOP por un decoy de flujo
equivalente, repara el checksum PE y conserva el código de salida bajo Wine. El
workflow diferencial de Windows exige la prueba; su ejecución exact-main queda
pendiente. No valida las demás técnicas anti-desensamblado en PE.
AntiDisassembly añade también una celda preview para PE x86-64. La prueba bajo
Wine requiere una inyección, repara el checksum y conserva el código de salida;
el workflow diferencial de Windows exige ambos casos y está pendiente de CI
exact-main. El CI principal añade un smoke nativo de Windows para ambos casos y
StackStrings PE x86. El primer run exact-main (`46942896753`) completó las
pruebas unitarias de Windows, pero falló al exponer MinGW antes de ejecutar el
smoke. En el siguiente run (`46946142642`) el setup de MinGW y las pruebas
unitarias pasaron, pero el smoke nativo agotó su timeout de 10 minutos. Activé
la salida detallada, pero el siguiente run (`46953005744`) también agotó los
10 minutos sin completar. Ahora cada fixture corre en su propio paso limitado a
5 minutos y un validador exige los tres resultados; falta la validación CI
exact-main. Las celdas siguen siendo previews con evidencia local bajo Wine,
sin evidencia nativa Windows.
Las dos celdas cubren solo la sustitución segura de padding NOP.

Las pruebas nativas parametrizadas de DeadCodeInjection para PE x86 y x86-64
pasaron en el job Windows del workflow exact-main
[`46878837425`](https://github.com/seifreed/r2morph/actions/runs/46878837425).
La matriz registra ambas celdas como evidencia preview, limitada al reemplazo
de padding NOP y a preservar el resultado observable; la paridad general sigue
abierta.
La prueba nativa de PatternSubstitution PE x86-64 pasó en el job Windows del
workflow exact-main [`46882549069`](https://github.com/seifreed/r2morph/actions/runs/46882549069).
La matriz cuenta esa celda como preview; la cobertura PE general sigue abierta.
Se añadió una prueba equivalente para Mach-O x86-64 al job macOS Intel; su celda
preview pasó en el job macOS Intel del CI exact-main
[`46888381924`, job `143485732215`](https://github.com/seifreed/r2morph/actions/runs/46888381924/job/143485732215)
en `d6e5182b`. El smoke corrió desde la rueda instalada y ejecutó la prueba de
PatternSubstitution, que preservó exit code, stdout y stderr. La matriz registra
la celda como preview; esta prueba acotada no cierra la paridad general Mach-O.

El CI exact-main [`46860955280`](https://github.com/seifreed/r2morph/actions/runs/46860955280)
pasó sus 19 jobs en `fe8d93f4`. Su job de integración ejecutó el test diferencial
de DeadCodeInjection para ELF AArch64 con Linux/QEMU: sustituye padding NOP por
MOV-self y comprueba que el resultado sigue devolviendo 42. La matriz marca esta
única combinación como experimental; no demuestra paridad general.

El CI exact-main [`46866020075`](https://github.com/seifreed/r2morph/actions/runs/46866020075)
pasó sus 19 jobs sobre `dffbfa05`. La suite de integración incluye
`test_elf_arm32_dead_code_injection_preserves_emulated_exit_code` y ejecuta el
ELF ARM32 con `arm-linux-gnueabihf-gcc` y `qemu-arm`. La matriz registra esa
combinación como experimental. Solo se cubre el reemplazo de un tramo NOP en
una función mínima; no demuestra paridad general de ELF ARM32.

## Seguimiento de implementación — 2026-12-02

La campaña diferencial `46784779797` completó 86/86 jobs: 10.860 ejecuciones
clasificadas en la matriz core, 13.032 en la extendida, 370 muestras públicas,
2.220 medidas de recuperación estática con radare2, 1.005 pares de VM/QEMU, 46
casos de composición y 81 casos de preview multiplataforma. Las matrices core y
extendida registraron evidencia completa, cero errores y cero divergencias
semánticas en sus respectivos alcances Linux ELF x86-64. El CI de 19 jobs sobre
el `main` actual también pasó. Los árboles de `r2morph/` y `scripts/` del
diferencial coinciden con el `main` validado; el commit de campaña difiere en
documentación, pruebas y evidencia.

El commit exacto de `main` `baf550a9c8b869c08dfe602f47a1285a236221d0` pasó
los 19 jobs de CI en la ejecución [`46799399050`](https://github.com/seifreed/r2morph/actions/runs/46799399050).
En ese punto del seguimiento, los tres criterios release abiertos todavía
requerían campañas específicas; el estado vigente figura al inicio de este archivo.

La campaña deja evidencia reproducible en `docs/differential-run-2026-12-02-46784779797.json`
y en los reportes comprimidos que enlaza. Sus previews no prueban paridad
completa: siguen abiertos los criterios de cobertura de todos los analizadores
requeridos, paridad multiplataforma y resistencia publicable. La matriz
adversarial `46796367469`, iniciada sobre `f79ad63a`, tuvo nueve shards rechazados
por una discrepancia del validador del workflow: reconstruía bloqueos sin excluir
el slot opcional de Binary Ninja, aunque el resumen de campaña sí lo excluía.
Los informes de esos shards muestran 264/264 pasadas de angr por shard; esta
ejecución no se considera evidencia completa. El validador ahora reutiliza las
funciones compartidas de cálculo y totales de bloqueos. La matriz corregida
está en ejecución; falta completar y revisar todos sus artefactos antes de
actualizar los criterios. Binary Ninja es opcional y no bloquea esos criterios.

La ejecución corregida `46804665651` ya produjo el shard 3/32 con 264/264 filas
de pases y replay local de IDA Pro 9.5 completado para los 264 pares originales/
protegidos, sin errores ni delta de errores del decompilador. El artefacto base,
los binarios y el reporte fusionado están fijados por SHA-256 en
`docs/protection-adversarial-current-main-shard-03-2026-12-02-8c8cd25-summary.json`
y cubiertos por una prueba de integridad. Ocho pases no se aplicaron en ese
shard; los 31 restantes y los gates generales siguen abiertos. La evidencia no
demuestra todavía resistencia para todos los pases.

También se completó el replay de IDA para los shards 1, 2, 5, 6 y 7 de esa
ejecución: 1.320/1.320 pares, sin errores ni delta de errores del decompilador.
Los reportes y manifiestos CI con los hashes de entrada están preservados en
`docs/protection-adversarial-current-main-ida-shards-01-02-05-06-07-2026-12-02-8c8cd25-*`
y cubiertos por una prueba de integridad. De seis a ocho pases por shard no
aplicaron transformaciones. Los shards restantes, la cobertura completa de
analizadores y las pruebas generales de paridad y resistencia siguen pendientes.

El replay local añadió otros cinco shards (0, 9, 10, 11 y 13): 1.254/1.254
pares completados, sin errores ni delta de errores del decompilador. Los shards
10, 11 y 13 contienen 11 fixtures (242 filas); los shards 0 y 9 contienen 12
(264 filas). Los informes, manifiestos, binarios y prueba están fijados en
`docs/protection-adversarial-current-main-ida-shards-00-09-10-11-13-2026-12-02-8c8cd25-*`.
De cinco a ocho pases por shard no aplicaron transformaciones; esos resultados
no cierran el criterio general de resistencia.

El replay local añadió los shards 8, 14, 15, 17, 18 y 19: 1.474/1.474 filas
completadas, sin errores ni delta de errores del decompilador. En total hay
4.312/4.312 filas IDA publicadas para 17/32 shards de la campaña corregida.
Los datos fuente, entradas, hashes e integridad están fijados en
`docs/protection-adversarial-current-main-ida-shards-08-14-15-17-18-19-2026-12-02-8c8cd25-*`.
La campaña aún tiene shards pendientes; varios pases no produjeron mutaciones,
así que esta evidencia no cierra los gates de cobertura o resistencia.

El siguiente lote de replay terminó para los shards 4, 12, 21, 22, 23, 25,
26 y 27: 1.958/1.958 filas IDA sin errores ni delta del decompilador. La
evidencia publicada suma ahora 6.270/6.270 filas en 25/32 shards. Permanecen
pendientes los replays de los otros siete shards y los criterios globales.
Las pruebas de integridad recorren cada bundle una sola vez y verifican todos
los hashes sin repetir la descompresión por binario.

El CI de `82756148` falló antes de ejecutar pruebas: la matriz `ubuntu-latest`
resolvió a Ubuntu 26.04 y la instalación de toolchains cruzados agotó el timeout
de 15 minutos. El workflow queda fijado en Ubuntu 24.04 para esa matriz y amplía
a 30 minutos el límite de instalación. El primer CI posterior llegó a pruebas
en todos los jobs, con 6.017 tests aprobados y dos checks de regresión fallidos
porque aún exigían `ubuntu-latest` y un timeout uniforme de 15 minutos. Los
checks ahora reflejan Ubuntu 24.04 y los límites por instalación. El CI
exact-main `46822001885` pasó 19/19 jobs sobre `499a563d`, incluyendo matrices
multiplataforma, integración, fuzz/property, lint, typecheck y smoke del wheel.

El replay IDA cubre ahora los 32/32 shards: los shards 20 y 24 aportaron las
484 filas finales y el total es 7.964/7.964, sin errores ni delta del
decompilador. La campaña corregida `46804665651` pasó sus 33 jobs. El gate de
analizadores se cerró tras validar la cobertura agregada: los seis analizadores
base completaron 7.964/7.964 filas, IDA completó 7.964/7.964 replays locales,
y Unicorn completó sus cuatro filas AVX restantes con replay hash-pinneado.
Binary Ninja sigue siendo opcional y no está disponible. Los gates de paridad
multiplataforma y resistencia general siguen abiertos. La evidencia y sus
límites están en `docs/release-blockers.md`.

El emulador de pruebas añade fallback para cargas y stores `VMOVUPS` de 256
bits con prefijos VEX2/VEX3, que eran los opcodes concretos de cuatro filas sin
resultado Unicorn. Pasan 197 pruebas dirigidas y el replay hash-pinneado de los
cuatro pares exactos completó las ocho mediciones con exit code 42 en ambos
binarios de cada par. La prueba agregada de la matriz completa confirma que los
ocho analizadores requeridos cubren las 7.964 filas. Esto cierra únicamente el
criterio de analizadores; paridad multiplataforma y resistencia publicable
siguen pendientes.

El smoke de macOS Intel en CI ahora ejecuta también la prueba nativa de
reordenamiento de bloques de Mach-O x86-64 sobre nueve argumentos y exige que
exit code, stdout y stderr coincidan con el original. Un contrato unitario
comprueba que el job conserva esa prueba; pasaron 30 pruebas locales de contrato
de workflow y matriz de soporte, además de Ruff y Black. Esto hace obligatoria
una celda experimental ya declarada, sin afirmar paridad completa.

El validador del resumen adversarial de README aún exigía el texto histórico de
que el gate de analizadores seguía abierto. Ahora exige el estado vigente
(`all-analyzer criterion is complete`), manteniendo las campañas anteriores
como evidencia histórica. La prueba que valida los claims de soporte y release
pasó junto con Ruff, Black y `git diff --check`.

El CI exact-main `46852172309` encontró diez pruebas de informes históricos que
seguían esperando que el gate de analizadores estuviera abierto. Se actualizaron
para distinguir el estado actual (analizadores completos; paridad y resistencia
abiertas) del snapshot histórico del 24 de noviembre. Las diez pruebas pasan
localmente (48 tests dirigidos en total); Ruff, Black y `git diff --check`
también pasan. El workflow exact-main sigue en curso para este commit de origen,
por lo que no se registra como CI completo hasta que termine.

La evidencia diferencial publicada de Mach-O x86-64 ahora exige pruebas nativas
para los ocho pases declarados: sustitución de instrucciones y registros,
ofuscación de strings, constant unfolding, dead-code injection, NOP insertion,
instruction expansion y block reordering. El workflow ejecuta esos casos, el
validador XML exige cada resultado y el agregador asocia cada caso con su pase.
Los contratos unitarios fijan esa correspondencia; fortalece las celdas
experimentales declaradas, pero no cierra paridad global. En el host local
Darwin ARM64 pasaron tres de los ocho casos; cinco se omitieron porque exigen
macOS Intel. El resultado local no sustituye al artefacto requerido del runner
`macos-15-intel`.

La misma auditoría comparó el agregador con todas las celdas no oficiales
declaradas y encontró seis pases sin asociación de evidencia aunque sus casos
ya existían: string obfuscation en Mach-O ARM64, ELF ARM64/ARM32 y PE x86, y
block reordering en ELF x86-32 y PE x86-64. Se añadieron al reporte requerido y
a los validadores de workflow cuando faltaba esa exigencia. Una prueba unitaria
ahora contrasta automáticamente cada celda declarada con su caso JUnit requerido;
esto verifica trazabilidad de claims sin cerrar las 196 celdas aún no reclamadas.

El pase DeadCodeInjection ahora también reemplaza padding NOP en Mach-O ARM64:
el generador existente emite MOV-self sin cambiar flags, por lo que la exclusión
de liveness se mantiene para x86 pero no bloquea esta secuencia ARM-neutral. La
prueba nativa local pasó y compara ejecución, cambios del binario y firma ad-hoc.
El support matrix generado sube de 68 a 69 celdas declaradas/evidenciadas y de
46 a 47 celdas no oficiales con evidencia (19.42%); el gate de paridad sigue
abierto para las demás combinaciones. CI Apple Silicon y el artefacto diferencial
ahora deben ejecutar y exigir esta prueba.

El smoke de wheel instalado de CI Intel ya ejecutaba cinco de esos ocho pases
Mach-O x86-64. Añadí los casos de NOP insertion y instruction expansion para que
el CI de cada push cubra los ocho en `macos-15-intel`, además de exigirlos en la
campaña diferencial programada/manual. La validación local solo pudo ejecutar
tres casos en Apple Silicon; el CI Intel del nuevo commit debe confirmar los
ocho antes de atribuirles evidencia de esa ruta.

# Auditoría inicial — 2026-08-25 (histórica)

El veredicto, las cifras y el roadmap de esta sección describen la auditoría
inicial del 25 de agosto de 2026. No representan el estado actual. Para el
estado vigente, consulta `Estado actual` al inicio, `docs/one-zero-readiness.json`
y `docs/release-blockers.md`.

# Veredicto inicial

**r2morph está en una *alpha avanzada* como framework general y en una *beta controlada/de laboratorio* para su ruta más madura: virtualización de código en ELF x86-64.**

Mi valoración global actual es de **5/10 de madurez**:

| Área                         |    Madurez | Valoración                                                         |
| ---------------------------- | ---------: | ------------------------------------------------------------------ |
| Arquitectura interna         | **7,5/10** | Bien separada, extensible y con controles de seguridad             |
| Virtualización ELF x86-64    |   **6/10** | Funciona en escenarios controlados y tiene pruebas nativas         |
| Transformaciones generales   |   **5/10** | Bastante superficie implementada, evidencia desigual               |
| PE, Mach-O, ARM y AArch64    | **3–4/10** | Soporte todavía experimental o parcial                             |
| Calidad y pruebas            |   **5/10** | Mucha inversión en testing, pero reproducibilidad inconsistente    |
| Seguridad frente a analistas |   **4/10** | Resultados prometedores, aún sin validación adversarial suficiente |
| Preparación para release     |   **3/10** | El `main` actual no está verde en CI                               |
| Preparación para producción  |   **3/10** | Aún no ofrece un contrato de soporte suficientemente cerrado       |

No lo considero un simple prototipo. Hay una base de ingeniería seria. Pero tampoco lo presentaría todavía como un protector multiplataforma listo para proteger software real frente a ingeniería inversa profesional.

La mejor definición comercial/técnica hoy sería:

> **Framework experimental de transformación y virtualización de binarios, con soporte avanzado y controlado para ELF x86-64.**

No todavía:

> “Protector universal de ELF, PE y Mach-O para cuatro arquitecturas.”

---

# Lo mejor del proyecto

## 1. La arquitectura está bien planteada

El flujo interno está separado en parsing, validación, planificación de pases, transformación, reensamblado y verificación. También hay dependencias y conflictos entre pases, orden determinista, políticas de seguridad, modos operativos y comprobaciones que intentan fallar de forma cerrada antes de producir un binario incorrecto. Eso es mucho más maduro que acumular mutaciones directamente sobre bytes.

La separación entre:

* núcleo,
* API,
* CLI,
* pipeline,
* pases,
* análisis,
* patrones,
* seguridad,
* transparencia y auditoría,

te deja una base adecuada para evolucionar hacia un producto serio.

## 2. Hay una inversión real en ingeniería de calidad

El proyecto incluye Ruff, mypy, Semgrep, `pip-audit`, OSV, generación de SBOM, Hypothesis, cobertura, pruebas en distintos sistemas y versiones de Python, pruebas de paquetes y validaciones de seguridad operacional. No es el típico proyecto de investigación que solo funciona desde el entorno del autor.

El informe automático incluido en el repositorio afirma, para su entorno de auditoría, **4.868 tests superados, 21 omitidos, 11 módulos de transformaciones y entre 25 y 30 pases según el contador utilizado**. Es una cifra notable, aunque debe interpretarse como evidencia generada por el propio repositorio, no como una certificación independiente.

## 3. El virtualizador ELF x86-64 ya tiene sustancia

La documentación de madurez del virtualizador presenta pruebas de:

* bloques aritméticos;
* múltiples bloques básicos;
* dependencias entre registros;
* uso de stack;
* bifurcaciones y bucles;
* compilación, virtualización y ejecución real de ELF.

El informe contabiliza 154 pruebas específicas, entre ellas 17 casos nativos de compilación → transformación → ejecución, y lo clasifica como apto para “uso controlado”. También obtiene una valoración interna de análisis dinámico de 84/100.

Eso significa que **sí existe un núcleo técnico demostrable**. No es solo una colección de clases, interfaces y pases ficticios.

## 4. La documentación reconoce limitaciones

El README no oculta que:

* ELF x86-64 es el objetivo más maduro;
* la virtualización completa se concentra en ELF x86-64;
* requiere análisis adicional mediante angr;
* la cobertura de instrucciones es limitada;
* puede aumentar considerablemente el tamaño;
* algunos pases basados en patrones pueden producir falsos positivos o negativos;
* AArch64 y otros objetivos funcionan en modalidad de mejor esfuerzo;
* el resultado debe validarse antes de usarse en producción.

Esa honestidad técnica es positiva. El problema no está tanto en las advertencias, sino en que la portada general puede transmitir más homogeneidad de soporte de la que realmente existe.

---

# Hallazgo inicial: `main` estaba rojo

A fecha de **25 de agosto de 2026**, el último workflow publicado para el `HEAD` actual, ejecutado el 21 de agosto, terminó en fallo.

El job de pruebas unitarias ni siquiera llegó a ejecutar la suite:

* el control de inventario localizó 3.832 tests;
* durante la recogida aparecieron errores `ModuleNotFoundError: No module named 'r2morph'`;
* se ejecutaron cero tests;
* no se generó `coverage.xml`.

Esto parece, en ese job concreto, un problema de instalación o importación del paquete, no necesariamente una regresión del motor. Sin embargo, también aparecen fallos independientes en:

* pruebas de integración;
* fixtures entre versiones de Python;
* fixtures multiplataforma;
* Windows;
* macOS con Python 3.13.

Mientras esos jobs no estén investigados, no puede asumirse que todo el problema sea únicamente un `pip install -e .` ausente.

Por tanto:

**No haría ahora mismo una release estable ni una beta pública promovida como confiable.**

Sí podrías publicar una **`0.4.0-alpha.1`**, pero únicamente después de restaurar el CI y delimitar claramente el soporte.

---

# La mayor asimetría de madurez

r2morph tiene dos niveles distintos que ahora aparecen demasiado mezclados.

## Nivel A: lo realmente demostrado

* Linux.
* ELF.
* x86-64.
* Un subconjunto definido de transformaciones.
* Virtualización de funciones relativamente contenidas.
* Pruebas nativas end-to-end.
* Uso de laboratorio, investigación y evaluación controlada.

Esto está alrededor de **6/10**.

## Nivel B: la visión global del producto

* ELF, PE y Mach-O.
* x86, x86-64, ARM y AArch64.
* Numerosos pases combinables.
* Virtualización y protecciones contra análisis.
* Experiencia homogénea en varios sistemas.
* Uso en binarios reales y complejos.

Esto está alrededor de **3–4/10**, porque la cobertura funcional y la evidencia no son equivalentes en todos los objetivos. El propio README describe ELF como estable, PE como alpha y Mach-O como experimental, mientras que la integración más madura sigue siendo ELF x86-64.

La solución no es retirar características, sino **hacer explícita una matriz de soporte por capacidad**.

---

# Qué falta técnicamente

## 1. Reproducibilidad real

Tienes una auditoría que afirma 4.868 pruebas superadas, mientras el workflow actual inventaría 3.832 tests y después falla antes de ejecutarlos. No significa necesariamente que una cifra sea falsa: pueden estar contabilizando casos distintos, dependencias opcionales o entornos diferentes. Pero sí demuestra que actualmente no existe una única fuente reproducible de verdad.

Hay que garantizar que:

1. un desarrollador clona el repositorio;
2. instala mediante un comando documentado;
3. ejecuta exactamente la misma suite que CI;
4. obtiene el mismo inventario;
5. produce el mismo paquete;
6. ejecuta las pruebas sobre el paquete instalado, no solo sobre el árbol fuente.

## 2. Contrato preciso de compatibilidad

“Implementado” no debería equivaler a “soportado”.

Cada combinación debería tener estados separados:

* código presente;
* unidad probada;
* fixture probado;
* ejecutado de forma nativa;
* probado sobre corpus real;
* sometido a fuzzing;
* oficialmente soportado.

Por ejemplo:

| Pase                     | ELF x86-64         | ELF AArch64  | PE x86-64    | Mach-O ARM64 |
| ------------------------ | ------------------ | ------------ | ------------ | ------------ |
| Instruction substitution | Soportado          | Experimental | Alpha        | Experimental |
| Control-flow flattening  | Soportado limitado | Experimental | Experimental | No soportado |
| Code virtualization      | Beta controlada    | No soportado | No soportado | No soportado |

Esto evitará que el usuario confunda la existencia de un backend con una garantía funcional.

## 3. Semántica incompleta del virtualizador

La propia evaluación de madurez identifica carencias importantes:

* acceso de memoria con determinadas semánticas de dirección;
* llamadas a funciones;
* llamadas indirectas;
* punto flotante y SIMD;
* varargs;
* excepciones y unwinding;
* threads;
* señales;
* análisis estático de liveness/SSA.

El diseño actual depende en parte de ejecución simbólica dinámica, lo que limita la cobertura de caminos y puede hacer que un comportamiento no observado durante el levantamiento quede fuera de la traducción.

Para un virtualizador comercial, las llamadas, memoria y cobertura de instrucciones no son mejoras secundarias: son bloqueantes para proteger funciones reales.

## 4. Validación adversarial

La evaluación reconoce que no se ha hecho todavía fuzzing ni pentesting específico del protector. También hay un benchmark estático prometedor —reducción de ensamblado y complejidad visible en una función pequeña—, pero una única función diminuta no demuestra resistencia general contra IDA, Ghidra, angr, Triton o ataques personalizados. Binary Ninja queda como herramienta opcional si ya está disponible; no se necesita ni se solicitará una licencia.

Necesitas medir por separado:

* corrección semántica;
* resistencia estática;
* resistencia dinámica;
* coste de ejecución;
* crecimiento del binario;
* automatización de la desvirtualización.

## 5. Deriva entre versión, documentación y realidad

El paquete continúa identificado como **0.3.0**, mientras el repositorio ha crecido mucho desde esa release.

Además, aparecen diferentes cifras:

* 18 pases anunciados en el README;
* 25 pases en el registro;
* 30 pases activos según el audit;
* 4.868 tests en el audit actual;
* 212 tests mencionados en la release 0.3.0 de marzo de 2026.

Esto no es un defecto del motor, pero sí de madurez de producto. Los contadores deberían generarse automáticamente desde el código y la suite.

---

# Roadmap recomendado

## P0 — Dejar el proyecto en estado publicable

### 1. Poner `main` completamente verde

No aceptaría como suficiente arreglar solo el import.

El objetivo debería ser:

* instalar primero el wheel construido;
* verificar `import r2morph`;
* ejecutar tests contra el wheel;
* ejecutar una segunda suite sobre el checkout si es necesario;
* solucionar todos los fallos de Windows y macOS;
* hacer obligatorios los jobs de la plataforma oficialmente soportada;
* evitar que jobs críticos queden omitidos por dependencias fallidas.

Añadiría explícitamente:

```bash
python -m build
python -m pip install --force-reinstall dist/*.whl
python -c "import r2morph; print(r2morph.__version__)"
python -m pytest
r2morph --version
```

### 2. Declarar un objetivo oficialmente soportado

Para la próxima release:

> **Soporte oficial inicial: Linux ELF x86-64.**

Y clasificaría el resto como:

* PE x86-64: preview/alpha;
* Mach-O: experimental;
* x86: experimental;
* AArch64/ARM: experimental;
* virtualización: solo ELF x86-64 y funciones compatibles.

Eso no empequeñece el proyecto. Al contrario: convierte una promesa difusa en un producto verificable.

### 3. Publicar `0.4.0-alpha.1`

No mantendría el identificador 0.3.0 para el estado actual.

La `0.4.0-alpha.1` debería incluir:

* matriz de soporte;
* inventario generado automáticamente;
* changelog;
* lista de limitaciones por pase;
* estado del CI;
* corpus exacto utilizado;
* commit asociado a cada informe de madurez.

### 4. Añadir gates de release

Como mínimo:

* 100 % de jobs obligatorios verdes;
* instalación y prueba del wheel;
* smoke test del CLI y API;
* mínimo inicial de cobertura, por ejemplo 75–80 %;
* cero fallos en corpus soportado;
* cero skips de pruebas críticas;
* generación de SBOM y provenance;
* comprobación automática de enlaces y contadores de documentación.

---

## P1 — Demostrar corrección sobre binarios reales

### 5. Crear un corpus de compatibilidad

Construiría un corpus público o reproducible con:

* GCC y Clang;
* `-O0`, `-O1`, `-O2`, `-O3`, `-Os`;
* PIE y no PIE;
* símbolos y stripped;
* linking dinámico y, cuando sea viable, estático;
* C y C++;
* funciones con switch, bucles, recursión y punteros;
* TLS;
* excepciones C++;
* binarios reales pequeños y medianos.

Cada muestra debe registrar:

* transformación aplicada;
* si fue omitida y por qué;
* resultado de ejecución;
* diferencia de rendimiento;
* diferencia de tamaño;
* resultado en IDA y Ghidra; Binary Ninja es opcional cuando esté disponible y
  su ausencia no bloquea la evaluación ni una release.

### 6. Hacer pruebas diferenciales

Para cada transformación:

1. ejecutar original;
2. ejecutar transformado;
3. comparar código de salida;
4. comparar stdout y stderr;
5. comparar archivos creados;
6. comparar efectos observables;
7. repetir con entradas generadas por propiedades y fuzzing.

No basta con comprobar que el binario transformado no se cae. Debe comportarse igual.

### 7. Asignar madurez individual a cada pase

Cada pase debería tener su propio informe:

* formatos soportados;
* arquitecturas;
* precondiciones;
* invariantes;
* instrucciones afectadas;
* riesgo de falso positivo;
* pruebas unitarias;
* pruebas end-to-end;
* impacto en rendimiento;
* eficacia frente a decompiladores;
* compatibilidad con otros pases.

Así podrás seleccionar un pequeño conjunto de pases “Tier 1” y dejar el resto como experimental.

---

## P2 — Completar el virtualizador

El orden que recomiendo es:

1. **loads y stores de memoria completos**;
2. **calls y returns directos**;
3. **llamadas indirectas**;
4. **cobertura amplia de flags e instrucciones**;
5. **punto flotante y SIMD**;
6. **varargs y ABI complejas**;
7. **excepciones y unwinding**;
8. **threads, TLS y señales**.

Mientras una función utilice una construcción no soportada, el motor debería:

* detectarla antes de transformar;
* rechazarla de forma cerrada;
* indicar la instrucción y dirección responsable;
* explicar qué capacidad falta;
* no producir un binario parcialmente virtualizado sin advertencia.

Después incorporaría un análisis estático de SSA/liveness o un modelo híbrido estático-simbólico. La ejecución simbólica es útil, pero no debería ser la única fuente de verdad sobre la semántica de una función.

---

## P3 — Resistencia real frente a ingeniería inversa

Una vez consolidada la corrección:

### 8. Benchmark de herramientas

Automatizaría evaluaciones contra:

* IDA Pro;
* Ghidra;
* Binary Ninja, opcional e informativo; no requiere licencia para este proyecto
  y su indisponibilidad no bloquea el benchmark ni la release;
* radare2;
* angr;
* Triton;
* emulación Unicorn;
* scripts propios de recuperación de CFG;
* identificación de handlers de VM;
* ataques de simplificación simbólica.

Mediría:

* funciones correctamente detectadas;
* CFG recuperado;
* pseudocódigo producido;
* similitud respecto al original;
* tiempo de análisis;
* posibilidad de identificar y extraer handlers;
* porcentaje de instrucciones virtuales simplificables.

### 9. Diversificación de la VM

Ahora mismo una VM funcional no implica una VM resistente.

Las siguientes capacidades serían:

* ISA virtual distinta por build o función;
* permutación de opcodes;
* handlers diversificados;
* dispatchers alternativos;
* superinstructions;
* codificación contextual;
* separación y fragmentación de handlers;
* integridad y anti-tamper;
* cifrado progresivo del bytecode;
* constantes protegidas;
* transformación dependiente de claves de build.

La prioridad debe ser evitar que desarrollar un desvirtualizador para una muestra permita resolver automáticamente todas las demás.

### 10. Fuzzing y revisión independiente

Como mínimo:

* fuzzing de parsers;
* fuzzing del decodificador y dispatcher de VM;
* fuzzing de relocations;
* fuzzing del ensamblado y reescritura;
* propiedades “original == transformado”;
* corpus de binarios malformados;
* revisión externa por alguien especializado en binary rewriting y virtualización.

---

# Cuándo consideraría que está en beta

Marcaría una beta cuando se cumplan simultáneamente estas condiciones:

* `main` verde de forma continuada;
* wheel instalado y probado en CI;
* soporte oficial restringido y documentado;
* todos los pases soportados con pruebas nativas;
* corpus real reproducible;
* pruebas diferenciales;
* primera campaña de fuzzing;
* métricas de rendimiento y crecimiento;
* cero defectos críticos conocidos en el objetivo soportado;
* workflow de release ejecutado de principio a fin.

# Cuándo consideraría que está en 1.0

Para una 1.0 exigiría:

* API y CLI estables;
* política de compatibilidad y deprecación;
* matriz de soporte contractual;
* cobertura amplia de funciones reales;
* corpus público o reproducible;
* fuzzing continuo;
* revisión independiente;
* artefactos firmados;
* SBOM y provenance;
* resultados publicados de corrección, coste y resistencia;
* al menos un formato y una arquitectura con soporte verdaderamente completo.

---

# Mi prioridad exacta para las próximas semanas

El orden óptimo sería:

1. **Arreglar todo el CI, no solo el `ModuleNotFoundError`.**
2. **Congelar el soporte oficial en ELF x86-64.**
3. **Crear la matriz pase × formato × arquitectura × evidencia.**
4. **Publicar `0.4.0-alpha.1`.**
5. **Introducir pruebas del wheel instalado.**
6. **Crear corpus diferencial GCC/Clang.**
7. **Seleccionar entre cinco y ocho pases Tier 1.**
8. **Añadir fuzzing de parsers y equivalencia semántica.**
9. **Completar memoria y llamadas en el virtualizador.**
10. **Montar el benchmark automatizado contra decompiladores.**

La conclusión importante es que **no necesitas añadir veinte protecciones nuevas ahora**. El mayor salto de madurez vendrá de demostrar de forma reproducible que un subconjunto más pequeño funciona correctamente, en binarios reales y frente a herramientas reales. Después podrás ampliar formatos y arquitecturas sin que la superficie experimental crezca más rápido que la evidencia.

No pude ejecutar personalmente toda la suite en un clon local debido a las restricciones de red del entorno; por eso trato las 4.868 pruebas del informe interno como una cifra declarada por el repositorio. La situación del workflow público y sus errores sí corresponde al `HEAD` inspeccionado.
## Avance — 2026-12-07

Las pruebas de previews PE ARM64 ahora normalizan los RVA y las VA con
ImageBase que radare2 devuelve según el host. La selección de funciones para
OpaquePredicates queda fijada a las dos funciones del fixture en todos los
hosts, evitando que funciones auxiliares detectadas en Windows alteren el
muestreo. Las pruebas siguen exigiendo cambios de bytes, límites del fixture y
equivalencia emulada. El CI de Windows detectó estos fallos; el resto del job
PE x86/x64 había pasado. Pendiente revalidar en CI exact-main tras el arreglo.

## Avance — 2026-12-07

La resolución de tablas ELF ahora traduce las direcciones con base preferida a
direcciones de sección de radare2 únicamente cuando la dirección traducida cae
dentro de una sección y su segmento `PT_LOAD`. También normaliza los destinos
absolutos de sus entradas. Se añadió una prueba unitaria de contrato y se
conserva la integración generada con Clang como validación real de ET_EXEC.

## Avance — 2026-12-07

El CI exact-main `47895479605` encontró que las comprobaciones PE ARM64
calculaban offsets desde RVA aunque Windows publicaba VA, y que dos fixtures
dependían de funciones auto-detectadas por radare2. Los offsets ahora convierten
RVA a la forma de dirección del host y los tests establecen los límites de las
funciones del fixture. APIHashing verifica el salto guard y el `RET` leyendo
bytes, sin exigir que radare2 registre una función en esa dirección. La suite
focalizada pasa localmente; queda la revalidación del próximo CI exact-main.

## Avance — 2026-12-07

El CI exact-main `47899292081` mostró que el detector del cave PE para
CodeVirtualization comparaba direcciones de radare2 directamente con el RVA
del parser PE. Ahora relaciona las secciones por nombre y offset de archivo y
normaliza límites y referencias entrantes en coordenadas RVA, conservando las
comprobaciones de bytes respaldados, permiso ejecutable y ausencia de xrefs.
También se corrigió el fixture ARM64 de OpaquePredicates: tras declarar las
funciones con `af`, el test lee el `aflj` vivo y no la caché antigua creada por
`analyze("aaa")`. En macOS/Python 3.14.10 pasan 40 pruebas focalizadas; Ruff,
Black, mypy del módulo y `git diff --check` pasan. El job de integración Linux
del mismo CI tuvo 60 fallos, todos presentes en el run anterior (72 fallos); no
aparecieron IDs de fallo nuevos. El StackStrings PE ARM64 que devuelve no-op
en Linux/Windows sigue requiriendo diagnóstico; este avance no lo resuelve ni
cierra `cross_platform_parity`.

## Avance — 2026-12-07

La prueba de `CodeMobility × ELF64 AArch64` ya no exige que el cave elegido
coincida con un offset fijo dentro de `.text`. Verifica que el rango notificado
por la mutación esté dentro de los bytes cero reservados, después de la función
y separado de ella; las comparaciones de estado, tamaño de imagen y bytes
modificados siguen activas. La suite focalizada pasa en macOS/Python 3.14.10.
El CI exact-main nuevo aún debe confirmar este ajuste.

## Avance — 2026-12-07

Las pruebas IA-32 de `CodeVirtualization` localizan la secuencia fijada dentro
de la sección ejecutable del artefacto y convierten su offset de archivo a la
dirección que publica radare2. Esto reemplaza tres direcciones PE/Mach-O/ELF
hardcodeadas y se aplica también a los casos de rollback e imagen relocatable.
El test PE ARM64 de StackStrings ahora adjunta bytes, xrefs, parser de
referencias y setup/call al fallo, sin cambiar la ruta productiva ni relajar su
expectativa. Las 31 pruebas focalizadas pasan en macOS/Python 3.14.10; Ruff,
Black y `git diff --check` pasan. Falta que CI Linux/Windows confirme la
conversión IA-32 e informe el diagnóstico de StackStrings; no se afirma que
este último no-op esté corregido.

## Avance — 2026-12-07

La campaña diferencial encontró que su validador de shards esperaba un alcance
obsoleto para `platform_gap_scope`. Se alineó con la constante que publica el
generador y se añadió un contrato para evitar divergencias futuras. El test
focalizado pasa (17 pruebas con Python 3.14, sin cobertura global); Ruff y
`git diff --check` también pasan. La campaña iniciada sobre el commit anterior
`33e19f4d` no es evidencia del arreglo y reporta fallos en macOS ARM64, macOS
x86-64, ELF ARM32, ELF ARM64 y los shards diferenciales 3 y 15. El log de
macOS x86-64 atribuye su fallo a una resolución DNS al instalar radare2; el
diagnóstico del job macOS ARM64 y del shard 3 sigue pendiente de que termine la
campaña. El shard 15 sí detectó el alcance obsoleto que corrige este cambio.
`cross_platform_parity` continúa abierto.

## Avance — 2026-12-07

La campaña exact-main [`47913078867`](https://github.com/seifreed/r2morph/actions/runs/47913078867)
detectó deriva en sus validadores, no fallos de transformación. Los shards 7 y
9 completaron 230/230 ejecuciones cada uno, con 78 y 75 aplicaciones
respectivamente y sin errores ni fallos semánticos; el generador omite
dimensiones vacías de `platform_gap_scope` que el validador incluía al comparar
blockers. El smoke Windows PE ejecutó 66 casos sin fallos, errores ni skips,
pero el validador conservaba dos IDs antiguos de parametrización, omitía los
casos IA-32 ELF/Mach-O añadidos recientemente y requería una composición que
el selector `-k` no ejecutaba. Ambos validadores y sus contratos se alinearon
con los artefactos generados. Falta revalidar en CI exact-main y completar la
campaña; `cross_platform_parity` sigue abierto.

## Avance — 2026-12-07

El smoke macOS ARM64 de la campaña `47913078867` encontró dos problemas de
dominio de direcciones. En la mutación Mach-O ARM32, radare2 reporta en CI una
VA preferida; el stub sumaba de nuevo la base para `mprotect` y la dirección del
objetivo. El backend ahora prueba el dominio mediante `__TEXT,__text`, aplica
la base solo a offsets relativos y falla cerrado si el mapeo no coincide. La
prueba emuladora Mach-O ARM64 también normaliza target y cave a RVA antes de
sumar el slide cuando radare2 entrega VAs preferidas; sus aserciones de bytes,
ABI y equivalencia permanecen intactas. En macOS/Python 3.14 pasaron 47 pruebas
entre ambas integraciones y las tres suites unitarias SMC; Ruff (con la regla
RUF100 preexistente excluida), formato Ruff y `git diff --check` pasaron. Falta
la confirmación de los runners y la campaña sobre el nuevo `main`.

## Avance — 2026-12-07

La campaña [`47915598630`](https://github.com/seifreed/r2morph/actions/runs/47915598630)
confirmó Windows PE 67/67 casos y ELF ARM64 59/59. En macOS ARM64, el caso SMC
positivo ejecutaba el stub fuera del mapping porque los deltas a `mprotect` y
`sys_icache_invalidate` mezclaban una cave en VA preferida con offsets relativos.
El builder convierte target y cave al mismo dominio RVA, rechaza entradas
mixtas y genera el mismo stub para RVA/RVA y VA/VA; el JUnit reportó este fallo
antes del arreglo. En macOS x86-64, un test de normalización sumaba una base fija
a cualquier dirección que devolviera radare2, duplicando la base en hosts que
ya entregan VAs preferidas; ahora construye cada dominio desde `paddr` y el
segmento `__TEXT` del fixture. Las suites enfocadas pasan 71 pruebas en Python
3.14; Ruff, formato, mypy del módulo y `git diff --check` pasan. Falta revalidar
los dos fixes en runners y terminar la campaña; `cross_platform_parity` sigue
abierto.

## Avance — 2026-12-07

`APIHashing × ELF32 ARM/A32` ahora deriva si radare2 reporta direcciones
relativas o VAs preferidas a partir del mapeo de `.text` en `PT_LOAD`, y usa
esa diferencia al validar imports y construir las entradas absolutas del
despachador. El emulador de la fixture también normaliza las direcciones de
PLT según el mapeo. `APIHashing × Mach-O × ARM32/A32` acepta stubs verificados
reportados como offset de archivo, RVA o VA preferida. Esto corrige los
rechazos tempranos vistos en CI Linux 6.2.6. En macOS ARM64 con R2 6.2.6
pasaron 13 pruebas enfocadas; queda pendiente confirmar el comportamiento en
el runner Linux.

## Avance — 2026-12-07

`CodeMobility × PE32+ × AArch64` mantenía el rechazo de xrefs interiores, pero
su regresión simulaba solo comandos en RVA; ahora deriva las queries del `.text`
de radare2 y verifica que el xref interior se haya inyectado antes de comprobar
que no hubo escrituras. `SelfModifyingCode × PE32+ × ARM64` dejaba la fixture sin
mutar si radare2 usaba un bias de análisis distinto de cero o `ImageBase`. El
pase ahora valida ese bias comparando las direcciones de todas las secciones con
sus RVAs PE, y el stub acepta el dominio validado manteniendo referencias
position-independent. La prueba cubre base RVA y rebase del análisis y compara
los bytes del stub; la fixture sigue comprobando ejecución en base preferida y
reubicada, imports, estado y protección RX bajo Unicorn. Las suites PE ARM64
enfocadas pasan localmente. El log de CI no conserva el `ij` necesario para
confirmar qué `baddr` produjo el no-op, por lo que el runner Linux debe validar
la causa y el arreglo.

## Avance — 2026-12-07

El job de integración Linux del run `47915485666` encontró diferencias entre
las VAs preferidas que devuelve radare2 y los offsets de archivo usados en los
fixtures Mach-O. ImportObfuscation ahora mapea la dirección de cada stub de
importación desde `paddr` a la VA de su sección `__stubs` cuando el dato del
import está en dominio de archivo; direcciones ya expresadas como VAs se
conservan. Las pruebas ARMv7 A32 usan el call site y la cave descubiertos y
convierten las secciones a direcciones de ejecución desde el mapeo de archivo.
La emulación i386 también carga las secciones mediante ese mapeo, sin sumar la
base a una VA que ya la incluya. En macOS/Python 3.14 pasaron las suites
enfocadas: 8 pruebas, incluidas tres formas de dirección de import. Ruff lint y
`git diff --check` pasaron; Ruff format detecta dos ternarios preexistentes y no
relacionados en `import_obfuscation.py`. Falta confirmar estos cambios en un
runner Linux/R2 6.2.6; las fixtures continúan siendo emulación con metadata
sintética y no demuestran binding dyld ni ejecución Mach-O nativa.

## Avance — 2026-12-07

La prueba `FunctionOutlining × ELF32 ARM/A32` fallaba en CI antes de invocar el
pase porque asumía que `af @ cave` siempre crea una función `fcn.*` para el
padding cero. En los runners Ubuntu con radare2 6.2.6 esa auto-detección no
ocurre, mientras que en macOS sí. La regresión ahora inyecta en la caché una
entrada `aflj` equivalente, comprueba que el filtro productivo la excluye solo
si la región sigue siendo cero, no declarada y sin xrefs, y ejecuta la misma
prueba emulada del estado del target. No cambia el comportamiento del pase ni
amplía el contrato ELF ARM32. La suite enfocada pasó 11/11 pruebas en
macOS/Python 3.14; falta revalidar el test con el runner Linux.

## Avance — 2026-12-07

`SelfModifyingCode × Mach-O i386` fallaba en CI porque la comprobación auxiliar
exigía que `iij.plt` fuese offset; radare2 también puede reportarlo como VA
preferida. La prueba normaliza ambos dominios y sigue comparando la stub con la
resolución independiente desde las tablas Mach-O. En `SelfModifyingCode × Mach-O
x86-64`, el fixture sumaba la base preferida a una dirección de función que ya
podía incluirla; además, el resolver de runtime ahora convierte `plt`/`vaddr`
relativos o VA preferida al mismo dominio y exige que el resultado caiga dentro
de `__TEXT.__stubs`. La prueba emula el target y la cave como offsets del mapping.
`StackStrings × Mach-O ARM64` fallaba antes de mutar: el harness cargaba secciones
con VA preferida en un mapping iniciado en cero y arrancaba en un RVA fijo. Ahora
lee el base de `__TEXT`, normaliza las direcciones de sección y ejecuta con entry
y retorno en ese mapping; una regresión compara RVA y VA preferida. Las tres
suites enfocadas pasan 12/12 en macOS/Python 3.14; Ruff y Black pasan. El runner
Linux del run `47915485666` aún debe confirmar estas correcciones.

## Avance — 2026-12-07

El smoke diferencial macOS ARM64 instalaba LLVM, pero no pedía explícitamente
el paquete Homebrew `lld` ni comprobaba que los cuatro ejecutables requeridos
por las fixtures generadas (`clang`, `ld64.lld`, `lld-link` y `r2`) estuvieran
en `PATH`. El workflow ahora instala `llvm` y `lld`, expone ambos directorios y
falla en preparación con el nombre de la herramienta ausente, evitando que
pytest convierta el faltante en casos omitidos. En macOS Intel, la selección
ahora incluye explícitamente los casos Mach-O i386 de virtualización completa
y rollback tras fallo de lectura; el validador ya exigía sus IDs exactos.
Añadí contratos unitarios para ambos requisitos. La validación local está
pendiente; esto corrige la selección y preparación de evidencias, no confirma
todavía los resultados de los runners macOS.

## Avance — 2026-12-07

El contrato de README fijaba la superficie de `Function Outlining` antes de la
ampliación acotada ELF32 ARM/A32 y por eso rechazaba una descripción que ya
está respaldada por `support-matrix.json`. Ahora exige la fila del preview
estático `ET_EXEC`, la nota del fixture sobre la detección de padding cero en
radare2 y evidencia tanto de estado modelado como de rechazo seguro de layout.
Dos regresiones comprueban que quitar la explicación del fixture o la prueba de
rechazo vuelve a fallar el contrato. Los tres tests de README pasan en
macOS/Python 3.14; Ruff y las suites de contratos de workflow también pasan.

## Diagnóstico — PE ARM64 CodeVirtualization en macOS

El smoke `47925325705` comprobó que clang, ambos linkers LLD y radare2 estaban
instalados; el fallo ocurre después, en validación/detección de candidatos para
las variantes PE del fixture generado. Añadí contexto de `ij`, `iSj`, `aflj`,
`axlj`, arquitectura, versión de radare2 y bytes de entrada a esos asserts,
conservando todas las expectativas. Los cuatro casos PE pasan localmente con
el commit de radare2 `06a7c9d35468676cc3fe6ea299885cf53aa8ad9b`, así que la
causa específica del runner alojado sigue abierta y no se declara corregida.

## Avance — Normalización PE ARM64 en CodeVirtualization

El diagnóstico del run `47928685462` confirmó que radare2 reporta en ese runner
`.text` como VA preferida (`0x140001000`) y `ij.bin.baddr` como la ImageBase
PE (`0x140000000`), mientras el encabezado guarda el RVA `0x1000`; `arch=arm`
ya estaba permitido por el parser. Ahora se lee la ImageBase PE y se comprueba
que el sesgo informado por radare2 sea cero o exactamente esa base y que
`section_vaddr - baddr` coincida con el RVA y el offset de archivo. El modelo
conserva el dominio verificado de radare2 para `.text` y normaliza los sitios
de relocación al mismo dominio, de modo que entry, candidatos, caves y
rollback se comparen de forma coherente. Se rechazan sesgos distintos o
secciones que no prueban el mapeo.

Una regresión compara la misma fixture con direcciones RVA y VA preferida y
prueba tres combinaciones inconsistentes que deben fallar cerradas. Con
Python 3.15.2 y radare2 del commit `06a7c9d35468676cc3fe6ea299885cf53aa8ad9b`,
los 18 tests de `test_code_virtualization_aarch64_targets.py` pasan, incluidos
los cuatro casos PE que fallaban en macOS ARM64; Ruff y Black también pasan.
El smoke actualizado de macOS aún debe confirmar el resultado en el runner.

## Avance — Contrato de smoke macOS ARM64

El JUnit del run `47931645232` reportó 98 casos y cero fallos, pero el validador
rechazó la evidencia porque aún buscaba el node ID obsoleto
`test_code_virtualization_macho_arm64_target_is_rejected_before_mutation`.
Ahora exige el ID vigente
`test_code_virtualization_macho_arm64_target_is_in_support_envelope`, que
comprueba el objetivo real Mach-O sin modificar la muestra cuando no hay una
función elegible. El contrato unitario verifica que el workflow use ese ID y
que el viejo no vuelva a aparecer. Este arreglo alinea el gate con la prueba
ejecutada; no cambia el comportamiento del mutador.

## Avance — APIHashing Mach-O ARM32/A32

El CI de Linux 3.12 mostró que radare2 puede informar el mismo stub Mach-O
como offset de archivo, RVA o VA preferida. El resolver ya verificaba esas
formas al encontrar el stub, pero la comprobación del `BL` solo comparaba el
valor crudo con la dirección del import; por eso rechazaba un destino A32
válido como no verificado. Ahora compara únicamente las formas derivadas del
stub ya validado y rechaza destinos ajenos. Los rechazos también devuelven el
mismo esquema de resultado (`architecture`, algoritmo y contadores), evitando
que un `KeyError` oculte la causa real.

Se añadieron regresiones para los tres dominios admitidos, un destino no
relacionado y el esquema de resultado al rechazar. Los seis casos de
`test_api_hashing_macho_arm32_a32.py` pasan localmente; Ruff, Black y
`git diff --check` pasan. La confirmación del runner Linux queda pendiente.

## Avance — StackStrings Mach-O ARM64 sin xrefs de radare2

El CI de Linux encontró el literal Mach-O ARM64, pero radare2 no entregó un xref
usable y el pase lo dejó sin transformar. Añadí un fallback limitado a
`MACH064`: recorre funciones analizadas, reconoce únicamente `ADR x0` o
`ADRP/ADD x0`, y confirma que el puntero cae en el mismo offset file-backed de
`__cstring` antes de aceptar un `BL`. Se rechazan referencias múltiples o
formas no admitidas; no se supone que una ausencia de xrefs sea una referencia
válida.

Una regresión fuerza la ausencia de xrefs y una forma de puntero VA preferida
frente a las direcciones de sección relativas; el pase aun muta la fixture y
preserva su resultado emulado. Los cinco casos de
`test_stack_strings_macho_arm64.py` pasan localmente con Python 3.12 y radare2
6.2.6; Ruff, Black y `git diff --check` también pasan. Queda pendiente el nuevo
CI Linux.

# Avance — 2026-12-08

Se reforzó la evidencia de equivalencia de previews con Unicorn para Mach-O
i386, Mach-O ARM32/A32 y PE ARMNT Thumb. Las comparaciones ejecutan funciones
completas hasta un sentinel: cubren los 16 estados NZCV en los casos ARM y
estados x86 con combinaciones independientes de flags definidos y varios
valores de entrada. Las comprobaciones de `StringObfuscation` se limitan a
round-trip reversible, terminador y bytes de código sin cambios cuando el
literal de la fixture no está referenciado; no afirman decodificación en
ejecución.

Validación local en Python 3.15.2: 18 pruebas focalizadas pasan y 1 smoke
nativo se omite en este host. Revisión independiente de las pruebas: sin
hallazgos concretos. Esto fortalece evidencia para fixtures y estados
modelados; `cross_platform_parity` continúa abierto hasta que CI y la evidencia
completa de la matriz lo justifiquen.

## Avance — CI multiplataforma de previews

Los jobs dedicados de diferencial ahora ejecutan y exigen en sus reportes JUnit
los casos semánticos de Mach-O ARM32/A32 en macOS ARM64, Mach-O i386 en macOS
Intel y PE ARMNT Thumb en Windows. Los contratos locales evitan que desaparezcan
del comando, del filtro `-k` o del conjunto requerido por el validador. Pasan
22 pruebas del contrato, Ruff, Black, el parseo YAML (13 jobs) y
`git diff --check`; falta que estos runners publiquen evidencia verde para el
nuevo commit.

## Corrección — dependencia del smoke Windows ARM64

El CI exact-main `47948050680` detectó que el runner Windows ARM64 recogía el
módulo `test_pe_arm64_string_obfuscation.py` sin instalar Unicorn, requerido
por sus helpers Thumb. El error ocurría durante la importación, antes de correr
los casos nativos. El setup instala ahora Unicorn explícitamente. La regresión
del contrato falló antes del arreglo y las 10 pruebas del contrato pasan tras
el cambio; falta confirmar el runner remoto.

## Corrección — cobertura exigida por el agregador de plataformas

La campaña `47941616944` falló en `Build platform evidence summary`: los
comandos de los runners y `scripts/platform_evidence.py` no exigían el mismo
conjunto de casos. Los validadores ahora contrastan cada JUnit contra
`_REQUIRED_CASES`, y los cinco runners incompletos ejecutan los casos faltantes;
ELF x86-32 ya tenía el conjunto requerido. También se reemplazaron los node IDs
obsoletos de CodeVirtualization por los nombres actuales, incluidos los IDs
parametrizados sin el sufijo antiguo `-4102`.

Un contrato AST detecta referencias a pruebas inexistentes y otro fija los IDs
parametrizados actuales. Pasan 23 pruebas del workflow y 32 del contrato de
evidencia; Ruff, Black, YAML (13 jobs) y `git diff --check` pasan. Falta repetir
la campaña completa desde el SHA actual; la corrida anterior no valida estos
cambios.

## Avance — Evidencia nativa ELF x86-64

El job diferencial ELF x86-64 ahora exige pruebas semánticas para las celdas
seleccionadas de NOP, sustitución de instrucciones y registros, expansión,
constant unfolding, dead-code injection, CFF, AntiDisassembly,
PatternSubstitution, CodeVirtualization, ImportObfuscation,
SelfModifyingCode, StringObfuscation y CodeMobility. Se añadieron referencias
exactas a la matriz y el agregador las requiere en JUnit, evitando contar como
cobertura una prueba que no se ejecutó. No se asignó evidencia a celdas sin un
caso verificado.

InstructionExpansion ahora puede escribir secuencias equivalentes cuando su
codificación completa cabe en el rango original; sigue rechazando expansiones
que requieran crecimiento o relocación. Una fixture fuerza la codificación de
cuatro bytes de `shl rdi, 1` y prueba `add rdi, rdi; nop`, bytes mutados y el
mismo código de salida nativo 42. Las 14 pruebas seleccionadas pasan en Linux
x86-64 con Python 3.12 y radare2 6.2.6; fueron 14/14 sin skips después de
instalar clang/lld en el contenedor. Se actualizó README y la matriz exhaustiva.
La validación de contratos y la campaña CI exact-main de este avance siguen
pendientes; `cross_platform_parity` continúa abierto.

## Corrección — flags de IMUL en InstructionExpansion

Una revisión del caso x86 identificó que `imul r, 2` → `shl r, 1` no conserva
CF para todos los valores, y `imul r, 2` → `add r, r` tampoco reproduce CF/OF
de signed overflow. Se retiraron las tres reglas IMUL del pass y se añadió una
regresión Linux x86-64 que observa CF/OF con un valor que desborda, comprueba
que el pass no muta el binario y conserva el código de salida 3. La prueba se
exige también en el JUnit nativo y se enlaza en la celda InstructionExpansion.
La evidencia positiva sigue limitada a la reescritura `shl` → `add; nop` cuya
secuencia cabe en el rango original.

La misma revisión encontró que un fallo parcial de escritura o al rellenar bytes
sobrantes podía dejar el binario parcialmente mutado. El pass restaura los bytes
originales antes de continuar y propaga un error si esa restauración falla. Las
regresiones inyectan ambos fallos y comparan el archivo completo con su
contenido original.

## Corrección — alcance del agregador de plataformas

README ahora describe los ocho grupos del agregador actualizado en lugar de los
seis de la campaña anterior. Sigue siendo evidencia de casos y celdas
seleccionados; el gate `cross_platform_parity` permanece abierto hasta contar
con un agregado exact-main verificable y revisar su alcance declarado.

## Avance — evidencia de readiness anclada al run

El resumen agregado de CI ahora incluye run ID, intento y SHA medido. El gate
1.0 solo acepta `cross_platform_parity: complete` si la ledger declara el
alcance `bounded-eight-group-platform-smoke` y enlaza exactamente un resumen
con ese SHA, los ocho grupos completos, casos por pase presentes y cero
fallos/errores/skips. Se actualizaron release-blockers y README para aclarar
que el resultado valida fixtures y estados acotados, no paridad general de
entradas arbitrarias. Pasan 55 pruebas del gate y contrato de plataforma, dos
contratos del workflow, Ruff, Black, actionlint y `support_matrix.py --check`.
El run exact-main que produce la evidencia del HEAD actual sigue pendiente; la
ledger permanece abierta hasta recibir y archivar ese agregado.
