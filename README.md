# Vacina contra injeção SQL — uso e consulta de usuários

Demonstração em PHP da vulnerabilidade mais clássica da web,
**SQL Injection**, e da sua vacina: **PDO com placeholders**.

## O erro (causa da maioria dos incidentes)

```php
// ❌ O dado do usuário entra direto no texto do SQL
$sql = "SELECT * FROM users WHERE email = '$_POST[email]'";
```

Quem digita `' OR '1'='1` no campo muda o sentido da consulta
e recebe **todos** os usuários da tabela.

## A vacina

```php
// ✅ SQL e dado viajam separados: o banco nunca interpreta
//    o e-mail como parte do comando
$stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
$stmt->execute([$_POST['email']]);
```

Com placeholders, o ataque vira só um e-mail que não existe:
a consulta retorna **0 usuários**.

## Como rodar

Requer PHP com a extensão `pdo_sqlite` (banco de demonstração
em memória, com usuários de exemplo).

```bash
php consulta_usuarios.php                    # demonstração completa
php consulta_usuarios.php maria@exemplo.com  # consulta segura por e-mail
```

Saída da demonstração: na consulta normal, os dois jeitos acham
a Maria; no ataque `' OR '1'='1`, o jeito errado vaza os 3
usuários e o jeito correto retorna 0.
