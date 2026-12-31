# Quick Mart

An online shop and inventory system for a small business, written in PHP and MySQL.

## Features

- Public shop, products and orders
- Admin and staff roles, with registration codes for new staff
- Low stock levels, user management and shop settings
- Activity log of what staff change

## Run it

Requires PHP 8 and MySQL.

1. Create a database named `ioms_quickmart` and import `database/schema.sql`.
2. If your database is not on localhost with user `root` and no password, set `IOMS_DB_HOST`, `IOMS_DB_PORT`, `IOMS_DB_NAME`, `IOMS_DB_USER` and `IOMS_DB_PASS`.
3. Run `php -S localhost:8000` in this folder and open <http://localhost:8000>.

The sample administrator is `admin@example.com` with the password `ChangeMe123!`. Before putting the shop online, change that password and the sample registration codes in `database/schema.sql`. All people and orders in that file are made up.
