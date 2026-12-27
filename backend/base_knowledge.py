import re as _re
import unicodedata as _ud


BASE_DOCS = [
    {
        "id": "base_protocolo_maestro",
        "title": "Protocolo Maestro de Fisiología y Planificación de Élite",
        "category": "Base",
        "builtin": True,
        "status": "ready",
        "summary": """## 1. Distribución polarizada (modelo Seiler 80/20)
- El 80 % de las sesiones semanales en Zona 1-2 (por debajo del primer umbral ventilatorio VT1, esfuerzo conversacional, lactato < 2 mmol/L).
- El 20 % restante en Zona 4-5 (por encima del segundo umbral VT2, intervalos de VO2máx o umbral anaeróbico).
- Evitar acumular volumen innecesario en Zona 3 (zona gris), salvo en bloques específicos cercanos a media maratón o maratón.

## 2. Control de carga (ratio ACWR de Gabbett)
- Carga aguda = volumen/carga de los últimos 7 días. Carga crónica = promedio semanal de los últimos 28 días.
- Zona óptima de progresión: ratio entre 0,80 y 1,30.
- Si el ratio supera 1,30 y coincide con caída de VFC o déficit de sueño en las últimas 24 h, reducir el volumen un 20-30 % durante 48-72 horas.

## 3. Tapering pre-competición (Mujika)
- Entre 10 y 14 días antes de la carrera objetivo, reducir el volumen total entre un 40 % y un 50 % de forma progresiva.
- Mantener la frecuencia de entrenamientos y pequeños estímulos cortos a ritmo de competición (Z4) para preservar la activación neuromuscular sin generar fatiga.

## 4. Fuerza concurrente (Rønnestad)
- Priorizar cargas altas y pocas repeticiones: 3-4 series de 4-6 repeticiones con recuperación completa de 2-3 min, enfocadas en fuerza máxima y pliometría, evitando el fallo muscular para no comprometer la economía de carrera.
- Separar la fuerza pesada al menos 24-48 horas antes de las series clave de pista o umbral.

## 5. Decisión por VFC (HRV) y sueño de 24 h
- VFC equilibrada/alta + sueño 24 h >= objetivo: luz verde para sesión de calidad (Z4-Z5) o fuerza.
- VFC baja o déficit de sueño 24 h > 60 min: sustituir las series previstas por rodaje regenerativo en Z1-Z2 o descanso activo.""",
    }
]


SCIENCE_BLOCKS = [
    {
        "id": "sci_daniels",
        "title": "Daniels: VDOT, vVO2max y zonas E/M/T/I/R",
        "keywords": ["vdot", "vo2", "vo2max", "vvo2max", "zonas", "ritmos", "series", "intervalos", "repeticiones", "pista", "umbral", "tempo", "crucero", "marca", "prediccion", "equivalencia", "1500", "3000", "5k", "10k", "ritmo critico", "lt2", "lt1"],
        "text": """## Daniels (Running Formula): VDOT y zonas
- VO2 (ml/kg/min) = -4,60 + 0,182258·v + 0,000104·v² (v en m/min). %VO2max sostenible = 0,8 + 0,1894393·e^(-0,012778·t) + 0,2989558·e^(-0,1932605·t) (t en min). VDOT = VO2 / %VO2max de una marca reciente y máxima.
- vVO2max = velocidad con VO2 = VDOT. Predice otras distancias buscando el tiempo que devuelve el mismo VDOT. Usa marcas recientes, similares en terreno y condiciones; VDOT sirve para fijar ritmos, no es un VO2max de laboratorio.
- E (fácil, 59-74 % VO2max, 65-79 % FCmax): base y recuperación; 30 min a 2 h; no hay beneficio extra por ir más rápido.
- M (ritmo de maratón, ~80-85 % VO2max): tiradas con bloques específicos.
- T (umbral, ~83-88 % VO2max, ritmo sostenible ~1 h): continuo 20 min o crucero 5-15 min con 1 min de pausa por cada 5 min de trabajo; máx. 10 % del kilometraje semanal (en tiempo, hasta ~60 min).
- I (intervalos, 95-100 % VO2max, ritmo ~3K-5K): repeticiones de 3-5 min, recuperación en trote de duración similar o algo menor; máx. 8 % semanal o 10 km por sesión.
- R (repeticiones, 105-120 % vVO2max, ritmo de 1500 m a milla): 200-400 m con recuperación completa (2-3 min por cada minuto de trabajo); máx. 5 % semanal o 8 km. Mejora economía y velocidad, no el VO2max.
- Las sesiones de calidad (T+I+R) no deben pasar del 20-25 % del volumen semanal; tirada larga máx. 25 % o 2,5 h. Con calor, altitud o fatiga acumulada se baja el ritmo manteniendo el esfuerzo, no la duración.""",
    },
    {
        "id": "sci_magness",
        "title": "Magness: doble umbral, reclutamiento neuromuscular y lactato",
        "keywords": ["doble umbral", "umbral", "lactato", "series", "reclutamiento", "strides", "progresivos", "cuestas", "sprint", "neuromuscular", "velocidad", "fartlek", "lt2", "lt1", "intervalos", "velocidad critica", "ritmo critico", "d prima", "vvo2max", "noruego"],
        "text": """## Magness (Science of Running): sistemas de entrenamiento
- Cuatro sistemas: aeróbico de base (debajo de LT1, ~2 mmol/L), umbral (entre LT1 y LT2/velocidad crítica), VO2max y neuromuscular/anaeróbico. Cada sesión clave debe tener un objetivo único; la mezcla desordenada genera fatiga sin adaptación específica.
- Doble umbral (método noruego): dos sesiones el mismo día separadas 6-8 h, ambas por debajo de LT2 con lactato controlado (~2-4 mmol/L), p. ej. mañana 5×6 min o 6×1000 m y tarde 10×1 min o 4×2000 m, con pausas cortas (45-90 s). Se corre algo más lento que en un umbral clásico: debe terminar con la sensación de poder hacer una repetición más. Solo para atletas avanzados con base sólida (orientativo: más de 60-70 km semanales) y máximo 1-2 días por semana.
- Velocidad crítica (CV) y D': por encima de CV la reserva anaeróbica D' se gasta y se rellena al bajar de CV; las series largas cerca de CV son muy fatigantes y las cortas con pausas amplias toleran más intensidad.
- Reclutamiento neuromuscular: progresivos de 6-8 rectas de 15-20 s a ritmo de 800-1500 m con recuperación completa, y cuestas de 6-10 s al máximo con 2-3 min de pausa. Se añaden 1-2 veces por semana tras rodajes fáciles sin comprometer sesiones clave.
- Progresión: primero volumen aeróbico, luego umbral, después VO2max y por último velocidad; mantener un estímulo de cada sistema en pequeñas dosis durante todo el año. Calentar 10-20 min y terminar con trote suave.""",
    },
    {
        "id": "sci_pfitzinger",
        "title": "Pfitzinger: tiradas largas, deriva cardiaca y tapering",
        "keywords": ["tirada larga", "tirada", "largo", "maraton", "media maraton", "deriva", "taper", "tapering", "puesta a punto", "competicion", "carrera objetivo", "ritmo maraton", "kilometraje", "volumen semanal", "umbral", "rodaje medio", "recuperacion"],
        "text": """## Pfitzinger (Advanced Marathoning): estructura semanal
- Tirada larga: 25-30 % del volumen semanal, de 29 a 35 km (hasta ~2,5-3 h) para maratón; 24-29 km para media. Puede incluir bloques a ritmo de maratón (8-16 km) en la segunda mitad; no la combines con series de VO2max en la misma semana.
- Rodaje medio-largo (MLR): 18-24 km a ritmo aeróbico, la segunda sesión larga de la semana en planes de 80+ km.
- Umbral de lactato (LT): 20-40 min continuos o cruceros a ritmo de 15K-media maratón (~83-88 % de la FCreserva); VO2max: 3-5 min a ritmo de 3K-5K con recuperación en trote del 50-90 % del tiempo de trabajo.
- Deriva cardiaca: a ritmo constante, un aumento de FC de 3-5 % entre mitades es normal; más de 5-8 % indica falta de base aeróbica, deshidratación, calor o fatiga y es motivo de bajar ritmo o acortar.
- Regla de volumen: sube como máximo ~10 % semanal y baja ~20-25 % cada 3-4 semanas; dos días duros consecutivos solo con atletas avanzados, el resto separados por rodaje de recuperación.
- Tapering (apoyado por Mujika): maratón 2-3 semanas, media 8-10 días, 10K-5K 5-7 días. Reduce el volumen de forma progresiva (maratón: -20-25 %, -40-50 %, -55-65 % en la última semana) y mantiene intensidad y frecuencia con estímulos cortos a ritmo de carrera. La última sesión de calidad, 4-7 días antes; en la semana de carrera, rodajes cortos con 4-6 progresivos.""",
    },
    {
        "id": "sci_coggan_allen",
        "title": "Coggan/Allen: NP, IF, TSS, CTL/ATL/TSB y eficiencia",
        "keywords": ["potencia", "vatios", "watts", "np", "tss", "ctl", "atl", "tsb", "forma", "carga", "ftp", "eficiencia", "ef", "desacoplamiento", "deriva", "analisis", "bici", "ciclismo", "rodillo", "stryd", "acwr", "fitness", "fatiga acumulada"],
        "text": """## Coggan/Allen (Training and Racing with a Power Meter)
- NP = (media de la potencia suavizada a 30 s elevada a 4)^(1/4). IF = NP / FTP. TSS = duración(s)·NP·IF / (FTP·3600)·100; 1 h exacta a FTP = 100 TSS. Índice de variabilidad VI = NP / potencia media; <1,05 en salidas estables, >1,15 muy irregular.
- CTL (forma) = media exponencial de 42 días del TSS diario; ATL (fatiga) = media exponencial de 7 días; TSB (frescura) = CTL - ATL del día anterior.
- Lectura del TSB: -10 a -30 bloque productivo; <-30 riesgo de sobrecarga; +5 a +25 listo para competir; >+25 destreno. Subida sostenible de CTL: 3-7 TSS/día por semana (más de 8 eleva el riesgo de lesión o sobreentrenamiento).
- Zonas por % FTP: Z1 <55; Z2 56-75; Z3 76-90; Z4 91-105 (umbral); Z5 106-120 (VO2max); Z6 121-150 (anaeróbico); Z7 neuromuscular.
- Factor de eficiencia EF = NP / FC media (W/lpm); en carrera, velocidad (m/min) / FC. Una tendencia al alza con esfuerzo similar indica adaptación aeróbica.
- Desacoplamiento Pw:Hr = (EF 1ª mitad - EF 2ª mitad) / EF 1ª mitad × 100 en una sesión estable de 60-90 min o más en Z2: <5 % base aeróbica sólida; 5-10 % aceptable/en desarrollo; >10 % base insuficiente, calor, deshidratación o fatiga.
- En carrera sin potencia, estima carga con ritmo de umbral (rTSS) o con TRIMP/carga del reloj; mantén la misma métrica para comparar semanas.""",
    },
    {
        "id": "sci_friel",
        "title": "Friel: periodización, distribución de intensidad y zonas por LTHR",
        "keywords": ["plan", "planificacion", "periodizacion", "bloque", "bloques", "semana", "macrociclo", "mesociclo", "base", "build", "pico", "descarga", "objetivo", "temporada", "polarizado", "piramidal", "distribucion", "calendario", "progresion", "lthr", "umbral de lactato", "80/20"],
        "text": """## Friel (Triathlete's/Cyclist's Training Bible): planificación
- Macrociclo: Base (volumen aeróbico, fuerza, técnica), Build (específico, umbral y VO2max), Peak (afinado, 1-2 semanas de más calidad con menos volumen), Race y Transición. Fija carreras A (1-2 por temporada), B y C; solo la A define el pico.
- Mesociclo de 3 semanas de carga + 1 de descarga (3:1); atletas mayores de 40 años o con mala recuperación: 2:1. Semana de descarga: volumen -30-50 %, intensidad mantenida en dosis pequeñas.
- Progresión: volumen +5-10 % semanal como máximo; añade primero duración, luego frecuencia y por último intensidad. Orden de limitantes: durabilidad aeróbica, fuerza, velocidad de técnica/potencia.
- Distribución: polarizada (~80/5/15: Z1-2, Z3, Z4-5) para atletas con mucho volumen y recuperación; piramidal (~70-75/20/5-10) en la base y en deportes de larga distancia. Evita el exceso de Z3 salvo bloques específicos de media/maratón.
- Zonas por FC de umbral (LTHR, test de 30 min: media de los últimos 20 min) en carrera: Z1 <85 %; Z2 85-89 %; Z3 90-94 %; Z4 95-99 %; Z5a 100-102 %; Z5b 103-106 %; Z5c >106 % de LTHR.
- Cada semana define: una sesión clave de calidad (máx. 2-3 en total), una tirada larga, y días de rodaje o descanso entre sesiones duras. Ajusta el plan al estado real (VFC, sueño, RPE) en lugar de ejecutarlo a ciegas.""",
    },
    {
        "id": "sci_noakes_hutchinson",
        "title": "Noakes/Hutchinson: fatiga central, RPE y termorregulación",
        "keywords": ["rpe", "percepcion", "esfuerzo", "calor", "temperatura", "humedad", "hidratacion", "mental", "pacing", "estrategia", "fatiga central", "cansancio", "motivacion", "sensaciones", "deshidratacion", "altitud", "ritmo de carrera", "sudor", "frio", "limite"],
        "text": """## Noakes (Lore of Running) y Hutchinson (Endure): fatiga y esfuerzo
- Modelo del gobernador central: el cerebro regula el ritmo anticipando la duración y las condiciones; el RPE integra FC, temperatura, glucógeno, sueño y motivación. Un RPE alto con ritmo o vatios habituales y VFC baja señala fatiga acumulada o enfermedad: baja carga, no fuerces.
- Escala RPE (CR10): Z1-2 = 2-4; tempo/umbral = 6-7 (conversación entrecortada); VO2max = 8-9; sprints = 10. Úsala como segunda referencia cuando el ritmo o la FC no son fiables (calor, cuestas, viento).
- Estrategia de ritmo: reparto uniforme o ligeramente negativo (segunda mitad -1-2 %). Salir por encima del objetivo en los primeros minutos provoca acumulación de fatiga y pérdidas mayores al final.
- Calor: la temperatura central tolerable ronda los 39-40 °C; orientativamente, a partir de 15-20 °C el ritmo de maratón se enlentece ~1-2 % cada 5 °C. Con calor aumenta la deriva cardiaca: corrige ritmo por esfuerzo/FC. Aclimatación 10-14 días con 60-90 min diarios.
- Hidratación: beber según sed, con electrolitos en esfuerzos largos o con sudor abundante; evita perder >2 % del peso corporal y también beber en exceso (hiponatremia).
- Mente: divide la carrera en tramos cortos, usa mantras y atención a la técnica; entrena con sesiones largas bajo fatiga controlada para ampliar la tolerancia percibida al esfuerzo.""",
    },
    {
        "id": "sci_kenney_wilmore_costill",
        "title": "Kenney/Wilmore/Costill: VFC/HRV, recuperación y adaptación",
        "keywords": ["vfc", "hrv", "recuperacion", "sueno", "descanso", "fatiga", "pulso reposo", "reposo", "body battery", "lesion", "sobreentrenamiento", "readiness", "preparacion", "dormir", "adaptacion", "glucogeno", "nutricion", "rmssd", "fc maxima", "vo2max"],
        "text": """## Kenney/Wilmore/Costill (Physiology of Sport and Exercise): recuperación
- VO2max = gasto cardiaco máximo × diferencia arteriovenosa de O2; gasto = FC × volumen sistólico. FCmax estimada = 208 - 0,7·edad (Tanaka) con ±10 lpm de variación individual: mide siempre que puedas.
- VFC (RMSSD nocturno o matinal): compárala con tu línea base de 7-28 días. Dentro de ±0,5-1 DE = estado normal; caída >1 DE o >10 % durante 2-3 días, o VFC alta con pulso en reposo muy alto, indica fatiga o enfermedad: cambia calidad por rodaje fácil o descanso.
- Pulso en reposo: +5-7 lpm sobre la media de 2 o más días con sueño pobre, estrés o infección = señal de alarma. Recuperación de FC al minuto 1 >20-30 lpm en entrenados indica buena función autonómica.
- Sueño: 7-9 h; un déficit >60 min en 24 h o varios días seguidos empeora rendimiento, reparación y riesgo de lesión.
- Glucógeno: tras sesiones duras, 1,0-1,2 g/kg/h de carbohidrato en las primeras 4 h y 20-30 g de proteína; la reposición completa necesita ~24 h. El daño muscular tras excéntricos o largas dura 48-72 h.
- Adaptación: supercompensación tras 24-72 h de recuperación; el exceso de carga sin descarga (3-4 semanas) conduce a sobreentrenamiento funcional y luego no funcional. Entrenar en calor o altitud añade carga fisiológica que hay que descontar del volumen.""",
    },
]


def _norm(text):
    t = _ud.normalize("NFKD", str(text or "").lower())
    return "".join(c for c in t if not _ud.combining(c))


_KIND_BOOST = {
    "routine": ("sci_friel", "sci_daniels"),
    "analysis": ("sci_coggan_allen", "sci_pfitzinger", "sci_magness"),
    "chat": (),
}

SCIENCE_MAX_BLOCKS = 3
SCIENCE_MAX_CHARS = 4500


def _hit(kw, text):
    if len(kw) <= 3 or kw.isdigit():
        return _re.search(r"(?<![a-z0-9])" + _re.escape(kw) + r"(?![a-z0-9])", text) is not None
    return kw in text


def select_science(context, kind="chat", max_blocks=SCIENCE_MAX_BLOCKS):
    text = _norm(context)
    boost = _KIND_BOOST.get(kind, ())
    scored = []
    for i, b in enumerate(SCIENCE_BLOCKS):
        score = 0
        for kw in b["keywords"]:
            if _hit(_norm(kw), text):
                score += 2 if " " in kw else 1
        if b["id"] in boost:
            score += 1 + 0.1 * (len(boost) - boost.index(b["id"]))
        if score > 0:
            scored.append((-score, i, b))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [x[2] for x in scored[:max_blocks]]


def science_block(context, kind="chat", max_chars=SCIENCE_MAX_CHARS):
    blocks = select_science(context, kind)
    if not blocks:
        return ""
    share = max_chars // len(blocks)
    out = []
    for b in blocks:
        body = b["text"]
        if len(body) > share:
            body = body[:share].rsplit("\n", 1)[0]
        out.append(body)
    return "### Marco científico de referencia (aplícalo solo si es relevante)\n" + "\n\n".join(out)
