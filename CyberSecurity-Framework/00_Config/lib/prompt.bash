#!/bin/bash
# ============================================================
#  PROMPT - Pregunta los datos de un script leyendo su Uso:
#  Uso: source 00_Config/lib/prompt.bash
#
#  CONTRATO IMPORTANTE:
#    - toda la interfaz (avisos, preguntas, errores) va a STDERR
#    - por STDOUT solo salen los valores, uno por línea
#  Ese contrato es el que se rompió en la versión anterior del
#  gestor: imprimía el prompt a stdout y el llamante capturaba
#  el prompt entero como si fuera el parámetro.
# ============================================================

PROMPT_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
[[ -n "${PARAMS_LIB_DIR:-}" ]] || source "$PROMPT_LIB_DIR/params.bash"
[[ -n "${SESSION_LIB_DIR:-}" ]] || source "$PROMPT_LIB_DIR/session.bash"

# ─── Partir una línea de argumentos respetando comillas ────

# split_args <línea> → un token por línea
split_args() {
    local s="$1" out=() cur="" q="" c i
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        if [[ -n "$q" ]]; then
            if [[ "$c" == "$q" ]]; then
                q=""
            else
                cur+="$c"
            fi
        else
            case "$c" in
                '"')  q='"' ;;
                "'")  q="'" ;;
                ' '|$'\t')
                    if [[ -n "$cur" ]]; then
                        out+=("$cur")
                        cur=""
                    fi
                    ;;
                *) cur+="$c" ;;
            esac
        fi
    done
    [[ -n "$cur" ]] && out+=("$cur")
    ((${#out[@]})) || return 0
    printf '%s\n' "${out[@]}"
}

# ─── Etiqueta en castellano para cada tipo ─────────────────

_prompt_label() {
    local name="$1" type="$2"
    case "$type" in
        IP)         printf 'Equipo o IP (%s)' "$name" ;;
        DOMINIO)    printf 'Dominio (%s)' "$name" ;;
        URL)        printf 'URL completa (%s)' "$name" ;;
        PUERTO)     printf 'Puerto (%s)' "$name" ;;
        USUARIO)    printf 'Usuario (%s)' "$name" ;;
        CONTRASENA) printf 'Contraseña, no se muestra (%s)' "$name" ;;
        FICHERO)    printf 'Ruta de fichero (%s)' "$name" ;;
        INTERFAZ)   printf 'Interfaz de red (%s)' "$name" ;;
        *)          printf '%s' "$name" ;;
    esac
}

# ─── Validación ────────────────────────────────────────────

# Regla universal para cualquier valor tecleado.
_prompt_universal_ok() {
    local v="$1"
    [[ -z "$v" ]] && return 1
    [[ ${#v} -gt 512 ]] && return 1
    [[ "$v" == *$'\n'* || "$v" == *$'\r'* ]] && return 1
    [[ "$v" == -* ]] && return 1
    return 0
}

# Validación por tipo. IP y DOMINIO solo se validan como objetivo de sesión:
# hay huecos como <red> o <IP/RANGO> que no son una IP y no deben rechazarse.
_prompt_type_ok() {
    local type="$1" v="$2" part
    local -a parts
    case "$type" in
        PUERTO)
            [[ "$v" =~ ^[0-9]+([,-][0-9]+)*$ ]] || return 1
            IFS=',-' read -r -a parts <<< "$v"
            for part in "${parts[@]}"; do
                [[ "$part" =~ ^[0-9]+$ ]] || return 1
                (( part >= 1 && part <= 65535 )) || return 1
            done
            ;;
        DOMINIO)
            # Cada etiqueta separada por '.' encaja en el patrón; ninguna vacía.
            local rest="$v"
            while [[ "$rest" == *.* ]]; do
                part=${rest%%.*}
                rest=${rest#*.}
                [[ -n "$part" ]] || return 1
                [[ "$part" =~ ^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$ ]] || return 1
            done
            [[ -n "$rest" ]] || return 1
            [[ "$rest" =~ ^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$ ]] || return 1
            ;;
        URL)
            # Esquema http:// o https:// y ningún espacio en blanco.
            [[ "$v" =~ ^https?://[^[:space:]]+$ ]] || return 1
            ;;
    esac
    return 0
}

_prompt_validate() {
    local type="$1" v="$2"
    _prompt_universal_ok "$v" || return 1
    _prompt_type_ok "$type" "$v" || return 1
    return 0
}

# ─── Lectura de los datos ──────────────────────────────────

# Literal input boundary: no echo for secrets; no whitespace trimming/splitting.
# The destination is a caller-local variable (Bash dynamic scope).
_prompt_read_literal() {
    # Lee por la capa de entrada: descarta lo tecleado antes del prompt,
    # --secret cierra la línea en stderr y Ctrl+C devuelve 130 tal cual.
    if [[ "$1" == CONTRASENA ]]; then
        ui_read_line "$2" --secret
        return $?
    fi
    ui_read_line "$2"
}

# Closed SMB/PSExec full-list adapter. Selecting an entry never grants execution.
# stdout is exclusively argv (one literal field per line), like prompt_for_slots.
_prompt_stable_tool() {
    local script="$1" rel="$2" choice value line pos name kind type target def identity
    local rc_read
    local -a out=() slotlines=()
    printf '\n1. Preview sin operación (predeterminado)\n2. Ejecutar con posiciones explícitas\n3. Generar lanzador NUEVO\n0. Cancelar\nModo [1]: ' >&2
    rc_read=0
    ui_read_line choice || rc_read=$?
    if (( rc_read == 130 )); then return 130; fi
    if (( rc_read != 0 )); then return 2; fi
    case "$choice" in
        ''|1) printf '%s\n' --preview; return 0 ;;
        0|'!') return 1 ;;
        3)
            printf 'Destino NUEVO fuera del framework (0 o ! cancela): ' >&2
            _prompt_read_literal FICHERO value
            rc_read=$?
            if (( rc_read == 130 )); then return 130; fi
            if (( rc_read != 0 )); then return 2; fi
            [[ "$value" != 0 && "$value" != '!' ]] || return 1
            _prompt_universal_ok "$value" || return 1
            printf '%s\n' --generate "$value"
            return 0 ;;
        2) : ;;
        *) printf 'Modo no válido.\n' >&2; return 1 ;;
    esac
    target=$(session_target)
    mapfile -t slotlines < <(params_slots "$script")
    # Same strictly lexical identity as params_mode: './'-prefixed or duplicated
    # '/' forms select the adapter AND satisfy its position contract.
    identity=$(_params_stable_identity "$rel")
    case "$identity:${#slotlines[@]}" in
        04_Enumeration/smb/enum_smb.sh:2|06_PostExploitation/lateral_movement/ps_exec.sh:5) : ;;
        *) printf 'Contrato de posiciones no válido.\n' >&2; return 1 ;;
    esac
    for line in "${slotlines[@]}"; do
        IFS='|' read -r pos name kind type <<< "$line"
        # The session target is OFFERED explicitly; never substituted invisibly.
        def=''
        [[ "$pos" == 1 ]] && def="$target"
        if [[ -n "$def" ]]; then
            printf '➜ %s [%s] (0 o ! cancela): ' "$(_prompt_label "$name" "$type")" "$def" >&2
        else
            printf '➜ %s (0 o ! cancela): ' "$(_prompt_label "$name" "$type")" >&2
        fi
        value=''
        _prompt_read_literal "$type" value
        rc_read=$?
        if (( rc_read == 130 )); then return 130; fi
        if (( rc_read != 0 )); then return 2; fi
        [[ "$value" != 0 && "$value" != '!' ]] || return 1
        [[ "$pos" != 1 || -n "$value" ]] || value="$def"
        if [[ -z "$value" && "$kind" == opcional ]]; then
            continue
        fi
        # Password/command may begin with '-' and contain literal spaces, like
        # the generic slot loop; leaf validation stays final.
        if [[ "$type" == CONTRASENA || "$name" == COMANDO ]]; then
            [[ -n "$value" && ! "$value" =~ [[:cntrl:]] ]] || return 1
        else
            _prompt_validate "$type" "$value" || return 1
        fi
        out+=("$value")
    done
    printf '%s\n' "${out[@]}" --execute
}

# prompt_for_slots <script> <ruta-relativa>
#   stdout: valores, uno por línea
#   return: 0 ok | 1 cancelado por el usuario (!) | 2 fin de entrada
#   | 130 interrumpido. Sin límite de intentos; un obligatorio vacío repregunta.
prompt_for_slots() {
    local script="$1" rel="$2"
    local mode usage example target def value prompt read_rc
    local pos name kind type line up msg
    local errores avisado secret literal ord n
    local ex_rest ex_cmd ex_tok ex_line
    local -a slotlines=() out=() ex_tokens=() rebuilt=()
    local -a defaults=()

    mode=$(params_mode "$script" "$rel")
    if [[ "$mode" == stable ]]; then
        _prompt_stable_tool "$script" "$rel"
        return $?
    fi
    # A closed consumer under any other lexical identity (absolute path, extra
    # prefix) must never fall into the generic slot loop. Refuse explicitly
    # instead of degrading mode.
    if params_is_stable_identity "${rel:-$script}"; then
        printf '✖ %s: identidad no canónica; usa la ruta relativa exacta al framework. No se piden credenciales por la vía genérica.\n' \
            "${rel:-$script}" >&2
        return 1
    fi
    [[ "$mode" == "none" ]] && return 0

    usage=$(params_usage "$script" 2>/dev/null) || usage=""
    example=$(params_example "$script" 2>/dev/null) || example=""

    mapfile -t slotlines < <(params_slots "$script")
    local slot_count=${#slotlines[@]}

    # ─── Cabecera: Ejemplo con la posición CONTRASENA como [oculto] ───
    # Si el número de tokens no cuadra con los huecos, se omite la línea.
    ex_line=""
    if [[ -n "$example" && $slot_count -gt 0 ]]; then
        ex_rest=$(printf '%s' "$example" | sed -E 's/^.*\.(sh|py|ps1)//')
        ex_cmd=${example%"$ex_rest"}
        ex_tokens=()
        read -r -a ex_tokens <<< "$ex_rest"
        if (( ${#ex_tokens[@]} == slot_count )); then
            rebuilt=("${ex_tokens[@]}")
            ord=0
            for line in "${slotlines[@]}"; do
                IFS='|' read -r pos name kind type <<< "$line"
                [[ "$type" == CONTRASENA ]] && rebuilt[ord]="[oculto]"
                ord=$((ord + 1))
            done
            ex_line="$ex_cmd"
            for ex_tok in "${rebuilt[@]}"; do
                ex_line+=" $ex_tok"
            done
            ex_line=${ex_line% }
        fi
    fi

    {
        printf '\nEste script necesita datos\n'
        printf -- '────────────────────────────────────────────────────────\n'
        [[ -n "$usage" ]] && printf '  Uso: %s\n' "$usage"
        [[ -n "$ex_line" ]] && printf '  Ej.: %s\n' "$ex_line"
        printf '\n'
    } >&2

    # ─── Modo manual: el script usa banderas o subcomandos ───
    if [[ "$mode" == "manual" ]]; then
        printf '➜ Escribe los argumentos completos (vacío para cancelar): ' >&2
        read_rc=0
        ui_read_line line || read_rc=$?
        if (( read_rc == 130 )); then
            return 130
        fi
        if (( read_rc != 0 )); then
            return 2
        fi
        line=$(printf '%s' "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
        # `!` a solas cancela; la lectura mecánica no cambia.
        [[ "$line" == "!" ]] && { printf 'Cancelado.\n' >&2; return 1; }
        [[ -z "$line" ]] && return 1
        split_args "$line"
        return 0
    fi

    # ─── Valores por defecto del Ejemplo: ───────────────────
    local has_example=0
    if ! params_is_dangerous "$rel"; then
        if mapfile -t defaults < <(params_example_values "$script"); then
            has_example=1
        else
            defaults=()
            has_example=0
        fi
    fi

    target=$(session_target)

    (( slot_count )) || return 0

    n=0
    for line in "${slotlines[@]}"; do
        IFS='|' read -r pos name kind type <<< "$line"
        n=$((n + 1))

        # type siempre por params_type_of (nombre del hueco).
        type=$(params_type_of "$name")
        up=$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')

        secret=0; literal=0
        [[ "$type" == CONTRASENA ]] && secret=1
        (( secret )) && literal=1
        [[ "$up" == COMANDO ]] && literal=1

        def=""
        [[ "$has_example" == "1" ]] && def="${defaults[$((n - 1))]:-}"

        case "$type" in
            IP|DOMINIO)
                [[ -n "$target" ]] && def="$target"
                ;;
            URL)
                [[ -n "$target" ]] && def="http://$target"
                ;;
        esac

        # Un hueco CONTRASENA nunca toma valor por defecto de Ejemplo:.
        (( secret )) && def=""

        prompt=$(_prompt_label "$name" "$type")

        if [[ -n "$def" ]]; then
            printf '➜ %s [%s]: ' "$prompt" "$def" >&2
        else
            printf '➜ %s: ' "$prompt" >&2
        fi

        errores=0; avisado=0; value=""
        while :; do
            # Lectura: ui_read_line si la capa de entrada está lista; si no,
            # IFS= read -r. Secretos sin eco. rc130 tal cual; EOF -> 2.
            if [[ "${UI_READY:-0}" == 1 ]]; then
                if (( secret )); then
                    ui_read_line value --secret
                else
                    ui_read_line value
                fi
            else
                IFS= read -r value
            fi
            read_rc=$?
            if (( read_rc == 130 )); then
                return 130
            fi
            if (( read_rc != 0 )); then
                return 2
            fi

            # `!` a solas en cualquier hueco cancela.
            if [[ "$value" == "!" ]]; then
                printf 'Cancelado.\n' >&2
                return 1
            fi

            # Recorte solo si no es CONTRASENA ni COMANDO; los secretos conservan literal.
            if (( ! literal )); then
                value=$(printf '%s' "$value" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
                if [[ "$value" == "!" ]]; then
                    printf 'Cancelado.\n' >&2
                    return 1
                fi
            fi

            [[ -z "$value" ]] && value="$def"

            msg=""
            if [[ -z "$value" ]]; then
                # Vacío obligatorio sin defecto: vuelve a preguntar; solo `!` cancela.
                if [[ "$kind" == "opcional" ]]; then
                    value=""
                    break
                fi
                msg='  ✖ Hace falta un valor.'
            elif (( literal )); then
                # No vacío (ya comprobado) y sin caracteres de control.
                if [[ "$value" =~ [[:cntrl:]] ]]; then
                    msg="  ✖ Valor no admitido para $name."
                fi
            elif [[ "$value" == -* ]]; then
                msg='  ✖ No puede empezar por «-»: la herramienta lo leería como una opción.'
            elif ! _prompt_validate "$type" "$value"; then
                msg="  ✖ Valor no admitido para $name."
            fi

            if [[ -z "$msg" ]]; then
                break
            fi

            printf '%s\n' "$msg" >&2
            errores=$((errores + 1))
            # A partir del tercer error, una vez por hueco: cómo cancelar.
            if (( errores >= 3 && avisado == 0 )); then
                printf '  Escribe ! para cancelar.\n' >&2
                avisado=1
            fi
            printf '➜ %s: ' "$prompt" >&2
        done

        # Un opcional vacío entre dos valores conserva su posición (p. ej.
        # dominio, archivo vacío, empresa). Omitirlo desplaza los argumentos.
        out+=("$value")
    done

    # No añadir argumentos vacíos al final a scripts que no los necesitan.
    while ((${#out[@]})) && [[ -z "${out[${#out[@]}-1]}" ]]; do
        unset 'out[${#out[@]}-1]'
    done
    ((${#out[@]})) || return 0
    printf '%s\n' "${out[@]}"
    return 0
}

# ─── Capa de entrada ───────────────────────────────────────

# Instala el trap de INT: la interrupción se anota en una bandera y la lectura
# en curso devuelve 130; ninguna función aborta el proceso por su cuenta.
ui_install_int_trap() {
    UI_INTERRUPTED=0
    trap 'UI_INTERRUPTED=1; printf "\n" >&2; [[ -t 0 ]] && stty echo 2>/dev/null' INT
}

ui_reset_interrupt() {
    UI_INTERRUPTED=0
}

# 0 si hubo interrupción pendiente; 1 si no.
ui_interrupted() {
    [[ -n "${UI_INTERRUPTED:-}" && "${UI_INTERRUPTED:-0}" != 0 ]]
}

# Descarta lo tecleado antes de tiempo. Sin terminal no hay nada que tirar.
ui_flush_typeahead() {
    [[ -t 0 ]] || return 0
    while IFS= read -r -t 0.01 -n 1 _; do :; done
    return 0
}

# ui_read_line <var> [--secret] [--no-flush]
#   --secret    no muestra lo tecleado y cierra la línea en stderr
#   --no-flush  interno de ui_ask: el descarte ya se hizo antes del prompt
#   return: 0 línea leída | 1 EOF | 130 interrumpido
ui_read_line() {
    local var="$1" secret=0 rc=0 posix_prev=0
    [[ ${2:-} == --secret ]] && secret=1
    [[ ${3:-} == --no-flush ]] || ui_flush_typeahead
    # Bash solo interrumpe `read` con un SIGINT atrapado en modo POSIX
    # (documentado desde Bash 4.2): así Ctrl+C devuelve 128+2 en vez de
    # seguir esperando. Se activa solo durante la lectura y se restaura el
    # estado previo para no cambiar el modo del resto del gestor.
    [[ -o posix ]] && posix_prev=1
    set -o posix
    if (( secret )); then
        IFS= read -rs "$var"
        rc=$?
    else
        IFS= read -r "$var"
        rc=$?
    fi
    (( posix_prev )) || set +o posix
    (( secret )) && printf '\n' >&2
    [[ $rc -gt 128 ]] && return 130
    return "$rc"
}

# ui_ask <var> <prompt> [--secret]: descarta, pregunta por stderr y lee.
ui_ask() {
    ui_flush_typeahead
    printf '%s' "$2" >&2
    ui_read_line "$1" "${3:-}" --no-flush
}

# ui_pause [texto]: espera un Enter; sin entrada devuelve 1.
ui_pause() {
    ui_ask _ "${1:-Presiona Enter para continuar...} "
}

# ui_confirm <pregunta> [--defecto-no]: 0 sí | 1 no/EOF | 130 interrupción.
ui_confirm() {
    local answer rc=0
    ui_ask answer "$1 (s/N): "
    rc=$?
    (( rc == 130 )) && return 130
    (( rc != 0 )) && return 1
    case "$answer" in
        s|S|si|Si|SI|sí|Sí) return 0 ;;
        *) return 1 ;;
    esac
}

UI_READY=1
