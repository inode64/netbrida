# netbrida

**Servidor MCP escrito en Go para gestionar switches de red, cámaras IP, impresoras de red
y BMC de servidores, con soporte de IPMI.**

[English](README.md) | [Español](README.es.md)

> **Estado:** desarrollo inicial. El repositorio contiene la estructura del proyecto y sus
> comprobaciones de calidad; el servidor MCP aún no está implementado y `netbrida --version`
> es la única orden.

## Contenido

- [Requisitos](#requisitos)
- [Compilar desde el código fuente](#compilar-desde-el-código-fuente)
- [Desarrollo](#desarrollo)
- [Licencia](#licencia)

## Requisitos

- **Go 1.27.4 o posterior y Make** para compilar desde el código fuente. Los binarios se
  compilan sin CGO y no necesitan Go instalado para ejecutarse.
- **Python 3 y Node.js** solo para instalar las herramientas de análisis que usa `make check`.

## Compilar desde el código fuente

```sh
git clone https://github.com/inode64/netbrida.git
cd netbrida
make build
sudo make install
```

El binario se genera en `bin/netbrida` y se instala en `/usr/bin/netbrida`. Puedes cambiar
el destino con `PREFIX` y `BINDIR`; `DESTDIR` permite preparar paquetes.

Make usa `GOAMD64=v1` por defecto para mantener la compatibilidad con CPU x86-64 antiguas.
Puedes identificar una compilación con `make build VERSION=v1.2.3` y comprobar el resultado
con `netbrida --version`.

## Desarrollo

| Orden | Para qué sirve |
| --- | --- |
| `make tools` | Instala en `bin/` las herramientas de análisis fijadas en `tools/versions.mk`. |
| `make check` | Análisis estático, seguridad, compilación y pruebas; la misma puerta que ejecuta CI. |
| `make fmt` | Formatea el código Go. |
| `make test` | Ejecuta las pruebas con el detector de carreras y guarda la cobertura en `bin/coverage.out`. |
| `make fuzz FUZZ_PACKAGE=./internal/x FUZZ_TARGET=FuzzX` | Ejecuta fuzzing sobre un objetivo. |

## Licencia

netbrida es software libre con licencia **GPL-3.0-or-later**. Puedes redistribuirlo
y modificarlo según la versión 3 de la Licencia Pública General de GNU o cualquier
versión posterior. Se distribuye sin garantía. Consulta [LICENSE](LICENSE).
