# SAPD Recruitment System

Portal de reclutamiento para el San Andreas Police Department de Rolea Roleplay.

## Funciones iniciales
- Formulario público de solicitudes sin pedir correo electrónico.
- Folio de confirmación para cada solicitud.
- Panel administrativo privado con roles Director, Subdirector y Supervisor.
- Revisión de solicitudes, notas internas y estados.
- PostgreSQL para solicitudes y sesiones.
- Configuración preparada para Render.

## Despliegue en Render
1. Crear un Web Service desde este repositorio.
2. Añadir una base de datos PostgreSQL y vincular `DATABASE_URL`.
3. Variables: `NODE_ENV=production`, `SESSION_SECRET` (secreto aleatorio) y `ADMIN_USERS_JSON`.
4. El comando de inicio es `npm start`.

## Administradores
`ADMIN_USERS_JSON` es un arreglo JSON. Cada registro lleva `username`, `role` y `passwordHash`. Roles permitidos: `Director`, `Subdirector`, `Supervisor`.

Generar hashes bcrypt localmente:
```bash
node -e "console.log(require('bcryptjs').hashSync('CAMBIA_ESTA_CONTRASENA', 12))"
```
No guardar contraseñas reales en GitHub. Configurar los hashes solo como variable secreta en Render.

## Estado
Versión inicial de desarrollo. Antes de uso real: crear las cuentas administrativas, configurar variables y probar el despliegue. Las imágenes institucionales del escudo y fondo se añadirán cuando estén disponibles como archivos en el repositorio.
