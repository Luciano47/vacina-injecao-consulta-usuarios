<?php
// consulta_usuarios.php - Vacina contra injeção SQL: uso e consulta de usuários
//
// Demonstra, lado a lado, a consulta ERRADA (vulnerável a SQL Injection)
// e a consulta CORRETA (PDO com placeholders — a "vacina").
//
// Uso na linha de comando:
//   php consulta_usuarios.php                  roda a demonstração completa
//   php consulta_usuarios.php email@exemplo.com  consulta um e-mail do jeito seguro
//
// Requer a extensão pdo_sqlite (banco de demonstração em memória).

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Este programa deve ser executado na linha de comando.\n");
    exit(2);
}

if (!extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "Erro: extensão pdo_sqlite não está instalada.\n");
    exit(2);
}

// Banco de demonstração em memória, com usuários de exemplo
$pdo = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);
$pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, nome TEXT, email TEXT)');
$inserir = $pdo->prepare('INSERT INTO users (nome, email) VALUES (?, ?)');
foreach ([
    ['Luciano Alves Bucci', 'luciano@exemplo.com'],
    ['Maria Silva', 'maria@exemplo.com'],
    ['João Santos', 'joao@exemplo.com'],
] as $usuario) {
    $inserir->execute($usuario);
}

/**
 * ❌ ERRADO — a causa da maioria dos incidentes de SQL Injection.
 * O e-mail digitado pelo usuário entra direto no texto do SQL:
 * quem digita  ' OR '1'='1  muda o sentido da consulta.
 * (Mantido aqui só para a demonstração. NUNCA use assim.)
 */
function consultarVulneravel(PDO $pdo, string $email): array
{
    $sql = "SELECT * FROM users WHERE email = '{$email}'";
    return $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * ✅ CORRETO — a vacina: PDO com placeholders.
 * O SQL e o dado viajam separados; o banco nunca interpreta
 * o e-mail como parte do comando, digite o usuário o que digitar.
 */
function consultarSeguro(PDO $pdo, string $email): array
{
    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    $stmt->execute([$email]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function mostrar(string $rotulo, array $usuarios): void
{
    echo "{$rotulo}: " . count($usuarios) . " usuário(s)\n";
    foreach ($usuarios as $u) {
        echo "  #{$u['id']} {$u['nome']} <{$u['email']}>\n";
    }
}

// Consulta de um e-mail informado na linha de comando: sempre do jeito seguro
if (isset($argv[1])) {
    mostrar("Consulta segura por '{$argv[1]}'", consultarSeguro($pdo, $argv[1]));
    exit(0);
}

echo "=== Vacina contra injeção SQL: consulta de usuários ===\n\n";

echo "1) Consulta normal (maria@exemplo.com)\n";
mostrar('   Errado (vulnerável)', consultarVulneravel($pdo, 'maria@exemplo.com'));
mostrar('   Correto (placeholders)', consultarSeguro($pdo, 'maria@exemplo.com'));

$ataque = "' OR '1'='1";
echo "\n2) Ataque de SQL Injection digitando: {$ataque}\n";
mostrar('   Errado (vulnerável) — VAZOU TODOS', consultarVulneravel($pdo, $ataque));
mostrar('   Correto (placeholders) — vacina funcionou', consultarSeguro($pdo, $ataque));

echo "\nResumo: com placeholders, o ataque vira só um e-mail que não existe.\n";
