<?php
declare(strict_types=1);
header('Content-Type: text/html; charset=utf-8');

/* =====================================================================
   1. UTILITAIRES
   ===================================================================== */

function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** L'IP appartient-elle au réseau CIDR (v4 ou v6) ? */
function ipDansCidr(string $ip, string $cidr): bool
{
    $parts = explode('/', $cidr, 2);
    $reseau = $parts[0];
    $bits = isset($parts[1]) ? (int) $parts[1] : null;

    $ipBin = @inet_pton($ip);
    $reseauBin = @inet_pton($reseau);
    if ($ipBin === false || $reseauBin === false || strlen($ipBin) !== strlen($reseauBin)) {
        return false;
    }
    if ($bits === null) {
        return $ipBin === $reseauBin;
    }

    $octets  = intdiv($bits, 8);
    $reste   = $bits % 8;

    if ($octets > 0 && substr($ipBin, 0, $octets) !== substr($reseauBin, 0, $octets)) {
        return false;
    }
    if ($reste === 0) {
        return true;
    }
    $masque = chr((0xFF << (8 - $reste)) & 0xFF);

    return (substr($ipBin, $octets, 1) & $masque) === (substr($reseauBin, $octets, 1) & $masque);
}

/* =====================================================================
   2. IP DU VISITEUR
   ===================================================================== */

/** Plages officielles Cloudflare (https://www.cloudflare.com/ips-v4 et /ips-v6) */
const PLAGES_CLOUDFLARE = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
    '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
];

/** Proxies de confiance autorisés à renseigner X-Forwarded-For (ex. ton Nginx) */
const PROXIES_DE_CONFIANCE = [
    // '127.0.0.1',
    // '10.0.0.0/8',
];

function ipVisiteur(): array
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    $ip     = $remote;
    $source = 'REMOTE_ADDR';

    if (filter_var($remote, FILTER_VALIDATE_IP) !== false) {

        // Cas Cloudflare : l'en-tête n'est fiable que si la connexion vient de Cloudflare
        $viaCloudflare = false;
        foreach (PLAGES_CLOUDFLARE as $plage) {
            if (ipDansCidr($remote, $plage)) {
                $viaCloudflare = true;
                break;
            }
        }

        if ($viaCloudflare) {
            $cf = trim((string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? ''));
            if (filter_var($cf, FILTER_VALIDATE_IP) !== false) {
                $ip     = $cf;
                $source = 'HTTP_CF_CONNECTING_IP (Cloudflare)';
            }
        } else {
            // Cas reverse proxy de confiance (Nginx/Apache) : on prend la 1re IP publique de la chaine
            $proxyDeConfiance = false;
            foreach (PROXIES_DE_CONFIANCE as $plage) {
                if ($remote === $plage || (str_contains($plage, '/') && ipDansCidr($remote, $plage))) {
                    $proxyDeConfiance = true;
                    break;
                }
            }
            if ($proxyDeConfiance && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
                foreach (explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']) as $candidat) {
                    $candidat = trim($candidat);
                    if (filter_var($candidat, FILTER_VALIDATE_IP) !== false) {
                        $ip     = $candidat;
                        $source = 'HTTP_X_FORWARDED_FOR (proxy de confiance)';
                        break;
                    }
                }
            }
        }
    }

    return [
        'ip'     => $ip,
        'source' => $source,
        'remote' => $remote,
        'xff'    => (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''),
    ];
}

/* =====================================================================
   3. RESOLUTION DNS D'UN LIEN
   ===================================================================== */

const MAX_CNAME_HOPS = 5;

function extraireHote(string $saisie): ?string
{
    $saisie = trim($saisie);
    if ($saisie === '') {
        return null;
    }

    if (filter_var(trim($saisie, '[]'), FILTER_VALIDATE_IP) !== false) {
        return trim($saisie, '[]');
    }

    if (!preg_match('~^[a-z][a-z0-9+.\-]*://~i', $saisie)) {
        $saisie = 'http://' . ltrim($saisie, '/');
    }

    $hote = parse_url($saisie, PHP_URL_HOST);

    return (is_string($hote) && $hote !== '') ? (trim($hote, '[]') ?: null) : null;
}

function resoudre(string $hote, int $profondeur = 0): array
{
    $sortie = ['ipv4' => [], 'ipv6' => [], 'cname' => [], 'erreur' => null];

    if (filter_var($hote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $sortie['ipv4'][] = $hote;
        return $sortie;
    }
    if (filter_var($hote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $sortie['ipv6'][] = $hote;
        return $sortie;
    }

    // Domaines IDN (ex. .ma, .العربية) -> punycode
    if (function_exists('idn_to_ascii')) {
        $ascii = idn_to_ascii($hote, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        if (is_string($ascii) && $ascii !== '') {
            $hote = $ascii;
        }
    }

    $enr = @dns_get_record($hote, DNS_A | DNS_AAAA | DNS_CNAME);
    if (is_array($enr)) {
        foreach ($enr as $r) {
            $type = $r['type'] ?? '';
            if ($type === 'A')     { $sortie['ipv4'][] = $r['ip']; }
            if ($type === 'AAAA')  { $sortie['ipv6'][] = $r['ipv6']; }
            if ($type === 'CNAME') { $sortie['cname'][] = rtrim($r['target'], '.'); }
        }
    }

    // Alias sans adresse : on suit la chaine de CNAME
    if (!$sortie['ipv4'] && !$sortie['ipv6'] && $sortie['cname'] && $profondeur < MAX_CNAME_HOPS) {
        $suivant = resoudre($sortie['cname'][0], $profondeur + 1);
        $suivant['cname'] = array_merge($sortie['cname'], $suivant['cname']);
        return $suivant;
    }

    // Repli : resolveur systeme (IPv4)
    if (!$sortie['ipv4']) {
        $liste = @gethostbynamel($hote);
        if (is_array($liste)) {
            foreach ($liste as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $sortie['ipv4'][] = $ip;
                }
            }
        }
        // gethostbyname() renvoie l'hote inchange en cas d'echec -> validation obligatoire
        if (!$sortie['ipv4']) {
            $ip = gethostbyname($hote);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $sortie['ipv4'][] = $ip;
            }
        }
    }

    // Repli : resolveur systeme (IPv6)
    if (!$sortie['ipv6']) {
        $v6 = ipv6Systeme($hote);
        if ($v6 !== null) {
            $sortie['ipv6'][] = $v6;
        }
    }

    $sortie['ipv4'] = array_values(array_unique($sortie['ipv4']));
    $sortie['ipv6'] = array_values(array_unique($sortie['ipv6']));

    if (!$sortie['ipv4'] && !$sortie['ipv6']) {
        $sortie['erreur'] = "Aucune adresse IP trouvee pour \"$hote\" (domaine inexistant, DNS injoignable ou pas d'enregistrement A/AAAA).";
    }

    return $sortie;
}

function ipv6Systeme(string $hote): ?string
{
    if (!function_exists('socket_addrinfo_lookup')) {
        return null;
    }
    $infos = @socket_addrinfo_lookup($hote, null, ['ai_family' => AF_INET6, 'ai_socktype' => SOCK_STREAM]);
    if (!is_array($infos)) {
        return null;
    }
    foreach ($infos as $info) {
        $brut = $info['ai_addr'] ?? '';
        if (strlen($brut) >= 24) { // sockaddr_in6 : 8 octets d'en-tete + 16 octets d'adresse
            $ip = inet_ntop(substr($brut, 8, 16));
            if ($ip !== false) {
                return $ip;
            }
        }
    }
    return null;
}

/* =====================================================================
   4. TRAITEMENT
   ===================================================================== */

$visiteur = ipVisiteur();

$saisie   = isset($_GET['lien']) ? trim((string) $_GET['lien']) : '';
$hote     = null;
$resultat = null;
$message  = null;

if ($saisie !== '') {
    $hote = extraireHote($saisie);
    if ($hote === null) {
        $message = 'Lien invalide : impossible d\'en extraire un nom de domaine.';
    } else {
        $resultat = resoudre($hote);
    }
}
?>
<!doctype html>
<html lang="fr">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Mon IP et IP d'un lien</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 760px; margin: 2.5rem auto; padding: 0 1rem; color: #111; }
        h1 { font-size: 1.4rem; }
        h2 { font-size: 1.1rem; margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: .3rem; }
        .card { background: #f6f7f9; border: 1px solid #e1e3e8; border-radius: 8px; padding: 1rem; }
        .label { font-size: .8rem; text-transform: uppercase; letter-spacing: .04em; color: #666; }
        .value { font-family: ui-monospace, monospace; font-size: 1.15rem; word-break: break-all; }
        input[type=text] { width: 68%; padding: .55rem; border: 1px solid #bbb; border-radius: 4px; }
        button { padding: .55rem 1rem; cursor: pointer; }
        table { border-collapse: collapse; margin-top: 1rem; width: 100%; }
        th, td { border: 1px solid #ccc; padding: .45rem .6rem; text-align: left; font-family: ui-monospace, monospace; }
        th { background: #f2f2f2; }
        .err { color: #b00020; margin-top: 1rem; }
        .note { color: #555; font-size: .85rem; }
    </style>
</head>
<body>

    <h1>IP et resolution de lien</h1>

    <h2>Votre adresse IP</h2>
    <div class="card">
        <div class="label">IP detectee</div>
        <div class="value"><?= h($visiteur['ip'] !== '' ? $visiteur['ip'] : 'inconnue') ?></div>
        <p class="note">
            Source : <?= h($visiteur['source']) ?><br>
            REMOTE_ADDR : <?= h($visiteur['remote'] !== '' ? $visiteur['remote'] : '-') ?><br>
            X-Forwarded-For : <?= h($visiteur['xff'] !== '' ? $visiteur['xff'] : '-') ?>
        </p>
    </div>

    <h2>IP d'un lien</h2>
    <form method="get" action="">
        <input type="text" name="lien" placeholder="https://exemple.com/page ou exemple.com"
               value="<?= h($saisie) ?>">
        <button type="submit">Obtenir l'IP</button>
    </form>

    <?php if ($message !== null): ?>
        <p class="err"><?= h($message) ?></p>
    <?php endif; ?>

    <?php if ($resultat !== null): ?>
        <p>Hote analyse : <strong><?= h($hote) ?></strong></p>

        <?php if ($resultat['erreur'] !== null): ?>
            <p class="err"><?= h($resultat['erreur']) ?></p>
        <?php endif; ?>

        <?php if ($resultat['cname']): ?>
            <p class="note">Chaine CNAME : <?= h(implode(' -> ', $resultat['cname'])) ?></p>
        <?php endif; ?>

        <?php if ($resultat['ipv4'] || $resultat['ipv6']): ?>
            <table>
                <tr><th>Version</th><th>Adresse IP</th></tr>
                <?php foreach ($resultat['ipv4'] as $ip): ?>
                    <tr><td>IPv4</td><td><?= h($ip) ?></td></tr>
                <?php endforeach; ?>
                <?php foreach ($resultat['ipv6'] as $ip): ?>
                    <tr><td>IPv6</td><td><?= h($ip) ?></td></tr>
                <?php endforeach; ?>
            </table>
        <?php endif; ?>
    <?php endif; ?>

</body>
</html>
