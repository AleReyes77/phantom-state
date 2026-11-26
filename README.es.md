# PHANTOM STATE

**Encuentra los estados de seguridad que tu sistema nunca debería alcanzar.**

[English](README.md)

PHANTOM STATE es un verificador de modelos para control de acceso e interacción entre servicios. Explora todos los estados que puede alcanzar un sistema formado por usuarios, roles, sesiones, servicios, cachés y recursos, y reporta los **estados fantasma**: estados alcanzables que rompen un invariante de seguridad aunque ningún componente reporte un error.

![Estados fantasma encontrados en el ejemplo de la plataforma de reportes](docs/screenshots/findings.png)

## El problema

Un sistema puede tener usuarios autenticados correctamente, APIs funcionando, base de datos operativa, firewall configurado y servicios sin errores, y aun así ser inseguro. El peligro está en la **combinación**:

1. Un usuario con permisos limitados llama a una API pública.
2. La API reenvía la solicitud a otro servicio usando su propia cuenta de servicio, con permisos elevados.
3. Una caché guarda el resultado usando solo la URL como clave.

Cada pieza es defendible por separado. Juntas permiten que un usuario de otra empresa lea la nómina. Ningún escáner de vulnerabilidades conocidas lo detecta, porque nada es vulnerable por sí solo: el fallo es un *estado* que el sistema nunca debió permitir.

## Cómo funciona

1. **Describes el sistema** en YAML (o con el SDK de TypeScript): inquilinos, roles, usuarios, recursos, servicios, almacenes y endpoints.
2. **La capa de seguridad** lo convierte en una máquina de estados con seis invariantes incorporados: divulgación no autorizada, fuga entre inquilinos, modificación no autorizada, escalada de privilegios, autorización con sesión obsoleta y "confused deputy".
3. **El grounding** expande parámetros y cuantificadores sobre dominios finitos y simplifica.
4. **La reducción por cono de influencia** divide cada invariante en obligaciones y explora solo las variables relevantes (el ejemplo bancario pasa de ~10^50 estados a 63 mil).
5. **Tres motores** buscan violaciones: búsqueda exhaustiva en anchura (BFS), el solucionador SMT **Z3** (BMC, umbral de completitud y k-inducción) y pruebas basadas en propiedades con **Hypothesis**.
6. **Cada traza se reproduce** sobre el modelo completo antes de reportarse.
7. **El análisis de grafos** (NetworkX + Z3) encuentra puntos de estrangulamiento, rutas alternativas y el conjunto mínimo de correcciones, verificado sobre el grafo explorado.

## Inicio rápido

```bash
docker compose up --build
# panel: http://localhost:8080   API: http://localhost:8000/api/docs
```

O en local (Python 3.11+ y Node 20+):

```bash
pip install -e "engine[api]"
phantom scan examples/confused-deputy-cache.yaml
```

## Comandos

| Comando | Para qué sirve |
| --- | --- |
| `phantom scan MODELO` | Explora y reporta (texto, JSON, SARIF, HTML, Markdown, DOT, Mermaid). |
| `phantom validate MODELO` | Valida y resume el modelo. |
| `phantom expand MODELO` | Muestra el modelo formal generado por la capa de seguridad. |
| `phantom monitor MODELO --log eventos.jsonl` | Reproduce un log real y detecta si el sistema entró en un estado fantasma. |
| `phantom diff VIEJO NUEVO` | Compara dos versiones: estados fantasma nuevos, corregidos y pendientes. |
| `phantom serve` | Levanta la API REST y el panel web. |

La documentación completa está en [docs/](docs) (en inglés) y la guía detallada en PDF acompaña al proyecto.

## Licencia

[MIT](LICENSE)
