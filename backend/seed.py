PLACAS = {
    "ja-solar-600w-bifacial": {
        "nombre": "Placa Solar 600W Bifacial JA Solar TOPCon N-Type", "marca": "JA Solar", "potencia_w": 600, "eficiencia_pct": 23.2,
        "tecnologia": "N-Type TOPCon Bifacial", "voc_v": 52.79, "imp_a": 14.04, "peso_kg": 31.8, "precio_aprox_eur": 120,
        "uso_ideal": "Estructuras elevadas, pérgolas o cubiertas planas claras",
    },
    "risen-590w-bifacial": {
        "nombre": "Panel Solar Bifacial 590W Risen N-Type TOPCon Silver Frame", "marca": "Risen", "potencia_w": 590, "eficiencia_pct": 22.8,
        "tecnologia": "N-Type TOPCon Bifacial", "voc_v": 52.58, "imp_a": 13.40, "peso_kg": 31.0, "precio_aprox_eur": 103,
        "uso_ideal": "Mejor relación coste por vatio instalado",
    },
    "tensite-600w-monofacial": {
        "nombre": "Placa Solar 600W Monocristalina Tensite 30mm", "marca": "Tensite", "potencia_w": 600, "eficiencia_pct": 22.45,
        "tecnologia": "N-Type Half-Cut Monofacial", "voc_v": 52.00, "imp_a": 13.83, "peso_kg": 28.0,
        "uso_ideal": "Tejados inclinados de teja y menor peso",
    },
}


def seed_placas(store):
    created = []
    for doc_id, data in PLACAS.items():
        if store.get("placas_solares_candidatas", doc_id) is None:
            store.set("placas_solares_candidatas", doc_id, data)
            created.append(doc_id)
    return created
