import CoreImage.CIFilterBuiltins
import SentinelFFI
import SentinelKit
import SwiftUI
import UniformTypeIdentifiers

private let emergencyNumber = "112"

struct RootView: View {
    @ObservedObject var model: AppModel
    @State private var urgency = false

    var body: some View {
        if let app = model.app {
            TabView {
                AlertsView(app: app, alerts: app.alerts, noRoot: model.roots.isEmpty, urgency: $urgency)
                    .tabItem { Label("Alertes", systemImage: "exclamationmark.triangle") }
                MapView(app: app, plan: try? app.device.loadPlan(), mesh: app.mesh)
                    .tabItem { Label("Carte", systemImage: "map") }
                MessagesView(app: app, conversations: app.conversations)
                    .tabItem { Label("Messages", systemImage: "bubble.left.and.bubble.right") }
                PlanView(app: app)
                    .tabItem { Label("Plan familial", systemImage: "house") }
                MoreView(app: app)
                    .tabItem { Label("Plus", systemImage: "ellipsis.circle") }
            }
            .safeAreaInset(edge: .top) {
                Button("Mode urgence") { urgency = true }
                    .buttonStyle(.borderedProminent).tint(.red).frame(minHeight: 44).padding(.horizontal)
            }
            .fullScreenCover(isPresented: $urgency) { UrgencyView(app: app, alerts: app.alerts) { urgency = false } }
        } else {
            Text("SENTINEL : stockage verrouillé").padding()
        }
    }
}

// MARK: Alerts

struct AlertsView: View {
    let app: SentinelApp
    @ObservedObject var alerts: AlertFeed
    let noRoot: Bool
    @Binding var urgency: Bool

    var body: some View {
        List {
            if noRoot {
                Text("Aucune clé racine installée : aucune alerte ne peut être affichée comme officielle.")
                    .foregroundStyle(.red)
            }
            if UrgencyMode.shouldSuggest(alerts.alerts, now: app.clock.now()) {
                VStack(alignment: .leading) {
                    Text("Alerte officielle grave dans votre zone. Passer en mode urgence ?").bold()
                    Button("Passer en mode urgence") { urgency = true }.frame(minHeight: 44)
                }
            }
            if alerts.alerts.isEmpty { Text("Aucune alerte vérifiée en cours.") }
            ForEach(alerts.alerts) { a in
                VStack(alignment: .leading, spacing: 4) {
                    // The label comes only from the core's local verdict.
                    Text(a.exercise ? "EXERCICE · ce n'est pas une alerte réelle" : "OFFICIELLE · vérifiée sur l'appareil")
                        .bold().foregroundStyle(a.exercise ? Color.blue : Color.red)
                    Text(a.headline).font(.headline).accessibilityAddTraits(.isHeader)
                    Text(a.instruction)
                    Text("Émetteur : \(a.issuer)").font(.caption)
                }
            }
        }
    }
}

// MARK: Urgency mode

struct UrgencyView: View {
    let app: SentinelApp
    @ObservedObject var alerts: AlertFeed
    let exit: () -> Void
    @State private var sent = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Mode urgence").font(.largeTitle.bold()).foregroundStyle(.yellow).accessibilityAddTraits(.isHeader)
            big("Appeler les secours (\(emergencyNumber))") {
                if let u = URL(string: "tel:\(emergencyNumber)") { UIApplication.shared.open(u) }
            }
            big("Envoyer un SOS") { try? app.mesh.sendSos("SOS"); sent = true }
            if sent { Text("SOS signé envoyé dans le réseau maillé").foregroundStyle(.white) }
            if let a = alerts.alerts.first(where: { !$0.exercise }) {
                Text(a.headline).font(.title2.bold()).foregroundStyle(.white)
                Text(a.instruction).font(.title3).foregroundStyle(.white)
            }
            if let p = (try? app.device.loadPlan().meetingPoints())?.first {
                Text("Point de rendez-vous : \(p.name)").font(.title3).foregroundStyle(.white)
            }
            Spacer()
            Button("Quitter le mode urgence", action: exit).foregroundStyle(.yellow).frame(minHeight: 44)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Color.black)
    }

    private func big(_ title: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).font(.title2.bold()).frame(maxWidth: .infinity, minHeight: 72)
        }
        .background(Color.yellow).foregroundStyle(.black).clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

// MARK: Map (offline)

struct MapView: View {
    let app: SentinelApp
    let plan: PlanHandle?
    @ObservedObject var mesh: MeshController
    @State private var category = "need_help"
    @State private var text = ""
    @State private var place = 0
    @State private var result: String?
    @State private var highContrast = false
    private let categories = [("need_help", "Besoin d'aide"), ("flooding", "Inondation"), ("blocked_road", "Route bloquée"),
                              ("fire_smoke", "Feu ou fumée"), ("resources", "Ressources disponibles"), ("other", "Autre")]

    var body: some View {
        let points = ((try? plan?.meetingPoints()) ?? []).map { ($0.lat, $0.lon, $0.name) }
        let marks = points + mesh.sos.filter { !$0.lat.isNaN }.map { ($0.lat, $0.lon, "SOS") }
        let offline = app.offlineMap(meetingPoints: points.map { MapPoint(lat: $0.0, lon: $0.1, name: $0.2) },
                                     highContrast: highContrast)
        // One scrolling view: on a small phone the SOS and reports stay reachable.
        ScrollView { VStack(alignment: .leading) {
            Text("Carte hors ligne : points de rendez-vous et SOS reçus")
            if let offline {
                // The pack's vector map; otherwise the simple drawing below.
                OfflineMapView(map: offline).frame(height: 300)
                    .accessibilityLabel(marks.map(\.2).joined(separator: ", "))
                Button(highContrast ? "Couleurs normales" : "Contraste élevé") { highContrast.toggle() }
                Text("Carte hors ligne du paquet \(offline.country) · © les contributeurs d'OpenStreetMap").font(.caption)
            } else {
            Canvas { ctx, size in
                ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Color(white: 0.92)))
                guard let la0 = marks.map(\.0).min(), let la1 = marks.map(\.0).max(),
                      let lo0 = marks.map(\.1).min(), let lo1 = marks.map(\.1).max() else { return }
                for (lat, lon, name) in marks {
                    let x = (lon - lo0 + 0.01) / (lo1 - lo0 + 0.02) * size.width
                    let y = (la1 + 0.01 - lat) / (la1 - la0 + 0.02) * size.height
                    ctx.fill(Path(ellipseIn: CGRect(x: x - 7, y: y - 7, width: 14, height: 14)),
                             with: .color(name == "SOS" ? .red : .blue))
                }
            }
            .frame(height: 220)
            .accessibilityLabel(marks.map { "\($0.2)" }.joined(separator: ", "))
            }
            // Same information as text for VoiceOver and low vision.
            ForEach(Array(marks.enumerated()), id: \.offset) { Text("• \($0.element.2)") }
            community(points: points)
        }
        .padding() }
    }

    /// COMMUNITY reports nearby (always "unverified") and a form to report.
    @ViewBuilder
    private func community(points: [(Double, Double, String)]) -> some View {
        let places = (app.position.map { [($0.lat, $0.lon, "ma position (environ)")] } ?? []) + points
        Text("Signalements de proximité").font(.headline).accessibilityAddTraits(.isHeader)
        if mesh.communityReports.isEmpty { Text("Aucun signalement à proximité.") }
        ForEach(Array(mesh.communityReports.enumerated()), id: \.offset) { _, r in
            VStack(alignment: .leading) {
                Text(categories.first { $0.0 == r.category }?.1 ?? "Autre").bold()
                Text("Non vérifié · signalé par \(r.distinctAuthors) personne(s)")
            }
        }
        if places.isEmpty {
            Text("Position inconnue : autorisez la position approximative, ou ajoutez un point de rendez-vous dans le plan, pour situer un signalement.")
        } else {
            Picker("Catégorie", selection: $category) {
                ForEach(categories, id: \.0) { Text($0.1).tag($0.0) }
            }
            let p = places[min(place, places.count - 1)]
            Button("Près de : \(p.2)") { place = (place + 1) % places.count }.frame(minHeight: 48)
            TextField("Texte (280 caractères au plus)", text: $text)
            Button("Signaler") {
                result = mesh.reportCommunity(category: category, text: String(text.prefix(280)), lat: p.0, lon: p.1)
                    ? "Signalement envoyé (non vérifié)" : "Signalement refusé (trop de signalements récents)"
                text = ""
            }.frame(minHeight: 48)
            if let result { Text(result) }
        }
    }
}

// MARK: Messages

struct MessagesView: View {
    let app: SentinelApp
    @ObservedObject var conversations: Conversations
    @State private var showQr = false
    @State private var pasted = ""
    @State private var name = ""
    @State private var warning = false
    @State private var contacts: [ContactInfo] = []
    @State private var scanning = false

    var body: some View {
        NavigationStack {
            List {
                if warning {
                    Text("Attention : la clé de ce contact a changé. Vérifiez-la en personne avant d'accepter.")
                        .foregroundStyle(.red)
                }
                Section("Mon code QR (à montrer en personne)") {
                    Button(showQr ? "Masquer" : "Afficher") { showQr.toggle() }
                    if showQr, let card = try? app.myCard() { QRView(text: card.base64EncodedString()) }
                }
                Section("Ajouter un contact") {
                    TextField("Nom du contact", text: $name)
                    Button("Scanner son code QR") { scanning = true }.frame(minHeight: 44)
                    // Fallback without a camera: paste the QR content.
                    TextField("Ou coller le contenu du code QR", text: $pasted)
                    Button("Ajouter") { add(pasted) }
                }
                Section("Contacts") {
                    ForEach(contacts, id: \.fingerprint) { c in
                        NavigationLink("\(c.handle) · \(c.verification)\(c.keyChangePending ? " ⚠" : "")") {
                            ConversationView(app: app, conversations: conversations, peer: c.fingerprint)
                        }
                    }
                }
            }
            .onAppear { contacts = app.contacts() }
            .sheet(isPresented: $scanning) {
                QRScannerView { code in
                    scanning = false
                    add(code)
                }
            }
        }
    }

    private func add(_ text: String) {
        if let d = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)),
           let c = try? app.addContact(name.isEmpty ? "contact" : name, qr: d, inPerson: true) {
            warning = c.kind == "key-changed"
            contacts = app.contacts()
            pasted = ""
        }
    }
}

struct ConversationView: View {
    let app: SentinelApp
    @ObservedObject var conversations: Conversations
    let peer: String
    @State private var text = ""

    var body: some View {
        VStack {
            Text("Numéro de sécurité : \((try? app.device.safetyNumberWith(fingerprint: peer)) ?? "—")").font(.caption)
            List(conversations.with(peer)) { m in
                VStack(alignment: m.outgoing ? .trailing : .leading) {
                    Text(m.body)
                    if m.outgoing { Text(statusLabel(m.status)).font(.caption) }
                }
                .frame(maxWidth: .infinity, alignment: m.outgoing ? .trailing : .leading)
            }
            HStack {
                TextField("Votre message", text: $text)
                Button("Envoyer") {
                    if !text.isEmpty, (try? app.mesh.sendText(to: peer, body: text)) != nil { text = "" }
                }.frame(minHeight: 44)
            }.padding()
        }
    }

    private func statusLabel(_ s: String) -> String {
        switch s {
        case "in-transit": return "En route"
        case "relay-acked": return "Reçu par un relais"
        // "Livré" only ever comes from the recipient's signed receipt.
        case "delivered": return "Livré"
        case "failed": return "Échec"
        case "sent-elsewhere": return "Envoyé depuis un autre appareil"
        case "sent": return "Envoyé"
        default: return "En attente"
        }
    }
}

struct QRView: View {
    let text: String
    var body: some View {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        let ctx = CIContext()
        if let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
           let cg = ctx.createCGImage(out, from: out.extent) {
            return AnyView(Image(decorative: cg, scale: 1).interpolation(.none).resizable().frame(width: 260, height: 260)
                .accessibilityLabel("Mon code QR"))
        }
        return AnyView(EmptyView())
    }
}

// MARK: Family plan

struct PlanView: View {
    let app: SentinelApp
    @State private var plan: PlanHandle?
    @State private var kit: [PlanKitItem] = []
    @State private var reminders: [PlanReminder] = []
    @State private var item = ""
    @State private var scenarios: [PlanScenario] = []
    @State private var hazard = "flood"
    @State private var scenarioPoint = ""
    @State private var scenarioNote = ""
    @State private var scenarioContact = ""
    @State private var pointName = ""
    @State private var contactName = ""
    @State private var contactPhone = ""

    var body: some View {
        List {
            if !reminders.isEmpty {
                Section("À faire") {
                    ForEach(Array(reminders.enumerated()), id: \.offset) { _, r in Text(reminderText(r)) }
                    Button("Plan relu") { try? plan?.markReviewed(at: app.clock.now()); save() }
                    Button("Exercice fait") { try? plan?.markDrill(at: app.clock.now()); save() }
                }
            }
            Section("Trousse") {
                HStack {
                    TextField("Ajouter", text: $item)
                    Button("Ajouter") {
                        if !item.isEmpty, (try? plan?.addKitItem(label: item)) != nil { item = ""; save() }
                    }
                }
                ForEach(kit, id: \.id) { k in
                    Toggle(k.label, isOn: Binding(get: { k.done }, set: {
                        try? plan?.setKitDone(id: k.id, done: $0)
                        if $0 { try? plan?.setKitChecked(id: k.id, at: app.clock.now(), renewDays: 0) }
                        save()
                    }))
                    if k.done {
                        Button("À renouveler tous les 6 mois") {
                            try? plan?.setKitChecked(id: k.id, at: app.clock.now(), renewDays: 180); save()
                        }
                    }
                }
            }
            Section("Points de rendez-vous") {
                ForEach((try? plan?.meetingPoints()) ?? [], id: \.id) { p in
                    HStack {
                        Text(p.name)
                        Spacer()
                        Button("Retirer") { try? plan?.remove(section: "meeting_points", id: p.id); save() }
                    }
                }
                // Placed at the approximate position of the phone, on site:
                // no typed coordinates, no online map.
                TextField("Nom du point (ex. : gymnase)", text: $pointName)
                Button("Ajouter à ma position actuelle") {
                    if let pos = app.position, !pointName.isEmpty,
                       (try? plan?.addMeetingPoint(name: pointName, lat: pos.lat, lon: pos.lon)) != nil {
                        pointName = ""; save()
                    }
                }
                .disabled(app.position == nil || pointName.isEmpty)
                if app.position == nil {
                    Text("Position inconnue : autorisez la position approximative, puis rendez-vous sur place pour enregistrer le point.")
                        .font(.footnote)
                }
            }
            Section("Contacts d'urgence du plan") {
                ForEach((try? plan?.contacts()) ?? [], id: \.id) { c in
                    HStack {
                        Text("\(c.name) — \(c.phone)")
                        Spacer()
                        Button("Retirer") { try? plan?.remove(section: "contacts", id: c.id); save() }
                    }
                }
                TextField("Nom du contact", text: $contactName)
                TextField("Téléphone", text: $contactPhone).keyboardType(.phonePad)
                Button("Ajouter le contact") {
                    if !contactName.isEmpty, !contactPhone.isEmpty,
                       (try? plan?.addContact(name: contactName, phone: contactPhone)) != nil {
                        contactName = ""; contactPhone = ""; save()
                    }
                }
            }
            // The family's own choices per hazard; the official procedure
            // comes from the country pack, never from here.
            Section("Scénarios de la famille") {
                let points = (try? plan?.meetingPoints()) ?? []
                ForEach(scenarios, id: \.hazard) { sc in
                    HStack {
                        Text([Self.hazardName(sc.hazard),
                              points.first { $0.id == sc.meetingPoint }?.name,
                              sc.note.isEmpty ? nil : sc.note].compactMap { $0 }.joined(separator: " — "))
                        Spacer()
                        Button("Retirer") { try? plan?.clearScenario(hazardCode: sc.hazard); save() }
                    }
                }
                Picker("Situation", selection: $hazard) {
                    ForEach(Self.hazards, id: \.self) { Text(Self.hazardName($0)).tag($0) }
                }
                Picker("Point de rendez-vous", selection: $scenarioPoint) {
                    Text("aucun").tag("")
                    ForEach(points, id: \.id) { Text($0.name).tag($0.id) }
                }
                Picker("Contact à appeler", selection: $scenarioContact) {
                    Text("aucun").tag("")
                    ForEach((try? plan?.contacts()) ?? [], id: \.id) { Text($0.name).tag($0.id) }
                }
                TextField("Qui fait quoi", text: $scenarioNote)
                Button("Enregistrer le scénario") {
                    if (try? plan?.setScenario(hazardCode: hazard, meetingPoint: scenarioPoint.isEmpty ? nil : scenarioPoint,
                                               contact: scenarioContact.isEmpty ? nil : scenarioContact,
                                               note: scenarioNote)) != nil {
                        scenarioNote = ""; save()
                    }
                }
            }
        }
        .onAppear { plan = try? app.device.loadPlan(); refresh() }
    }

    private func save() {
        if let plan { try? app.device.savePlan(plan: plan) }
        refresh()
    }

    private func refresh() {
        kit = (try? plan?.kit()) ?? []
        reminders = (try? plan?.reminders(now: app.clock.now())) ?? []
        scenarios = (try? plan?.scenarios()) ?? []
    }

    /// Hazard codes of the core, in display order.
    static let hazards = ["flood", "earthquake", "wildfire", "storm", "heatwave",
                          "power_cut", "water_cut", "evacuation", "shelter_in_place", "industrial"]

    static func hazardName(_ code: String) -> String {
        switch code {
        case "flood": return "Inondation"
        case "earthquake": return "Séisme"
        case "wildfire": return "Feu de forêt"
        case "storm": return "Tempête"
        case "heatwave": return "Canicule"
        case "power_cut": return "Coupure de courant"
        case "water_cut": return "Coupure d'eau"
        case "evacuation": return "Évacuation"
        case "shelter_in_place": return "Mise à l'abri"
        case "industrial": return "Accident industriel"
        default: return code
        }
    }

    private func reminderText(_ r: PlanReminder) -> String {
        let item = kit.first { $0.id == r.item }?.label ?? ""
        switch r.kind {
        case "add_meeting_point": return "Ajoutez un point de rendez-vous familial"
        case "add_contact": return "Ajoutez un contact d'urgence"
        case "prepare_kit_item": return "À préparer : \(item)"
        case "renew_kit_item": return "À renouveler : \(item)"
        case "review_plan": return "Relisez le plan en famille"
        case "fix_scenario":
            return "Scénario « \(Self.hazardName(r.item ?? "")) » : le point de rendez-vous ou le contact a été retiré"
        default: return "Faites un exercice familial (trajet jusqu'au point de rendez-vous)"
        }
    }
}

// MARK: Assistant (AI level 1)

struct AssistantView: View {
    let app: SentinelApp
    @State private var q = ""
    @State private var answer: AssistantAnswer?
    @State private var contents = PackContents()
    @State private var country = Locale.current.region?.identifier ?? ""
    @State private var busy = false
    @State private var message: String?
    @State private var importing = false
    @State private var shareURL: URL?
    @State private var reading: (country: String, content: ContentView)?
    @State private var progressTick = 0
    /// Base URL of the SENTINEL server (Info.plist SENTINEL_PACK_SERVER, https). Empty: files only.
    private let server = (Bundle.main.object(forInfoDictionaryKey: "SENTINEL_PACK_SERVER") as? String) ?? ""
    // Documents and numbers come from the verified country pack; without
    // one, only the built-in emergency number.
    private var assistant: Assistant? {
        try? Assistant(documents: contents.documents,
                       numbers: contents.emergency.isEmpty
                           ? [EmergencyContact(service: "Urgences", number: emergencyNumber)] : contents.emergency,
                       now: app.clock.now())
    }
    private var paths: [(country: String, path: PathView)] {
        _ = progressTick
        return contents.installed.flatMap { p in
            ((try? app.packs.learningPaths(country: p.country, now: app.clock.now())) ?? []).map { (p.country, $0) }
        }
    }

    private func say(_ r: PackResult) {
        contents = app.packContents
        switch r {
        case .installed: message = "Paquet vérifié et installé."
        case .upToDate: message = "Déjà à jour : la version proposée n'est pas plus récente."
        case .unreachable: message = "Serveur injoignable, ou aucun paquet pour ce pays."
        case .refused: message = "Refusé : le paquet n'est pas authentique ou est abîmé. Rien n'a été installé."
        }
    }

    private var packSection: some View {
        Section("Paquet pays") {
            if contents.installed.isEmpty {
                Text("Aucun paquet pays installé : l'aide ne connaît que le numéro d'urgence 112.")
            }
            ForEach(contents.installed, id: \.country) { p in
                Text("\(p.country) — version \(p.version), mis à jour le \(Date(timeIntervalSince1970: TimeInterval(p.updatedAt)).formatted(date: .long, time: .omitted))")
            }
            if server.hasPrefix("https://") {
                HStack {
                    TextField("Pays (ex. : FR)", text: $country)
                    Button("Télécharger") {
                        busy = true
                        let c = country.uppercased()
                        DispatchQueue.global().async {
                            let r = app.downloadPack(server: PackServer(baseURL: server), country: c)
                            DispatchQueue.main.async { busy = false; say(r) }
                        }
                    }.disabled(busy || country.count != 2)
                }
            } else {
                Text("Téléchargement non configuré dans cette version : recevez le paquet sous forme de fichier.").font(.footnote)
            }
            Button("Ouvrir un fichier reçu") { importing = true }.disabled(busy)
            if let p = contents.installed.first {
                Button("Préparer le partage") {
                    let url = FileManager.default.temporaryDirectory.appendingPathComponent("sentinel-\(p.country).spkb")
                    try? FileManager.default.removeItem(at: url)
                    if (try? app.exportPackFile(country: p.country, path: url.path)) != nil { shareURL = url }
                }
                if let url = shareURL { ShareLink("Partager le paquet", item: url) }
            }
            if busy { Text("Vérification en cours…") }
            if let m = message { Text(m).bold() }
            Text("Un paquet n'est installé que s'il est signé par l'autorité de SENTINEL, quelle que soit sa provenance (serveur, proche, fichier).").font(.caption)
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else { return }
            busy = true
            DispatchQueue.global().async {
                // A received file is untrusted: copied, then verified by the core.
                let ok = url.startAccessingSecurityScopedResource()
                defer { if ok { url.stopAccessingSecurityScopedResource() } }
                let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("received.spkb")
                try? FileManager.default.removeItem(at: tmp)
                let r: PackResult = (try? FileManager.default.copyItem(at: url, to: tmp)) != nil
                    ? app.installPackFile(path: tmp.path) : .refused
                try? FileManager.default.removeItem(at: tmp)
                DispatchQueue.main.async { busy = false; say(r) }
            }
        }
    }

    private func levelText(_ s: String) -> String {
        switch s {
        case "locked": return "verrouillé"
        case "in_progress": return "en cours"
        case "complete": return "acquis"
        case "refresh_due": return "à revoir"
        default: return "en attente de validation"
        }
    }

    var body: some View {
        if let r = reading {
            // A validated content of the pack, with its source; the core
            // refuses to open the others.
            List {
                Button("Retour") { reading = nil }
                Text(r.content.title).font(.title2.bold())
                Text("Source : \(r.content.owner)").font(.caption)
                if r.content.reviewOverdue { Text("Révision en retard : vérifiez les consignes officielles.").foregroundStyle(.red) }
                ForEach(Array(r.content.sections.enumerated()), id: \.offset) { _, sec in
                    VStack(alignment: .leading) { Text(sec.heading).bold(); Text(sec.text) }
                }
                Button("J'ai terminé") {
                    try? app.packs.completeContent(id: r.content.id, at: app.clock.now())
                    reading = nil; progressTick += 1
                }
            }
        } else {
            mainList
        }
    }

    private var mainList: some View {
        List {
            packSection
            HStack {
                TextField("Votre question (ex. : stocker de l'eau)", text: $q)
                // AI level 2 with the system model where available (iOS 26), else
                // the core returns the level-1 quotes. Off the main thread.
                Button("Chercher") {
                    let question = q
                    let a = assistant
                    DispatchQueue.global(qos: .userInitiated).async {
                        let r = a?.askWithModel(question: question, k: 3, now: app.clock.now(), generator: SystemModel.generator())
                        DispatchQueue.main.async { answer = r }
                    }
                }
            }
            if let a = answer {
                if a.isEmergency {
                    ForEach(a.emergency, id: \.number) { Text("\($0.service) : \($0.number)").font(.title2.bold()).foregroundStyle(.red) }
                }
                if !a.summary.isEmpty {
                    VStack(alignment: .leading) {
                        Text("Résumé généré sur l'appareil, à vérifier dans les extraits cités [n]").bold()
                        Text(a.summary)
                    }
                }
                if a.citations.isEmpty { Text("Aucun passage trouvé dans les documents locaux.") }
                ForEach(a.citations, id: \.docId) { c in
                    VStack(alignment: .leading) {
                        Text("« \(c.quote) »")
                        Text("Source : \(c.title) — \(c.owner)").font(.caption)
                        if c.reviewOverdue { Text("Révision en retard : vérifiez les consignes officielles.").foregroundStyle(.red) }
                    }
                }
                Text(a.notice).font(.caption)
            }
        }
        .onAppear { contents = app.packContents }
    }
}

// MARK: More: help, learning, profile and settings

struct MoreView: View {
    let app: SentinelApp

    var body: some View {
        NavigationStack {
            List {
                NavigationLink { AssistantView(app: app) } label: {
                    VStack(alignment: .leading) {
                        Text("Aide").bold()
                        Text("Paquet de votre pays, numéros d'urgence, questions à l'assistant.").font(.footnote)
                    }.frame(minHeight: 44)
                }
                NavigationLink { LearnView(app: app) } label: {
                    VStack(alignment: .leading) {
                        Text("Apprendre").bold()
                        Text("Formations (gestes qui sauvent, préparation) et exercices physiques, pas à pas.").font(.footnote)
                    }.frame(minHeight: 44)
                }
                NavigationLink { ProfileView(app: app) } label: {
                    VStack(alignment: .leading) {
                        Text("Profil et réglages").bold()
                        Text("Votre identité sur ce téléphone, le réseau maillé, les paquets installés.").font(.footnote)
                    }.frame(minHeight: 44)
                }
            }
            .navigationTitle("Plus")
        }
    }
}

/// ACADEMY and FITNESS learning paths of the installed packs; only validated
/// contents open (the core withholds the others).
struct LearnView: View {
    let app: SentinelApp
    @State private var reading: (country: String, content: ContentView)?
    @State private var tick = 0

    private var paths: [(country: String, path: PathView)] {
        _ = tick
        return app.packContents.installed.flatMap { p in
            ((try? app.packs.learningPaths(country: p.country, now: app.clock.now())) ?? []).map { (p.country, $0) }
        }
    }

    private func levelText(_ s: String) -> String {
        switch s {
        case "locked": return "verrouillé"
        case "in_progress": return "en cours"
        case "complete": return "acquis"
        case "refresh_due": return "à revoir"
        default: return "en attente de validation"
        }
    }

    var body: some View {
        if let r = reading {
            List {
                Button("Retour") { reading = nil }
                Text(r.content.title).font(.title2.bold())
                Text("Source : \(r.content.owner)").font(.caption)
                if r.content.reviewOverdue { Text("Révision en retard : vérifiez les consignes officielles.").foregroundStyle(.red) }
                ForEach(Array(r.content.sections.enumerated()), id: \.offset) { _, sec in
                    VStack(alignment: .leading) { Text(sec.heading).bold(); Text(sec.text) }
                }
                Button("J'ai terminé") {
                    try? app.packs.completeContent(id: r.content.id, at: app.clock.now())
                    reading = nil; tick += 1
                }
            }
        } else {
            List {
                if paths.isEmpty { Text("Aucun parcours pour l'instant : installez le paquet de votre pays (Plus → Aide).") }
                ForEach([("academy", "Formations (ACADEMY)"), ("fitness", "Exercices (FITNESS)")], id: \.0) { kind, title in
                    let mine = paths.filter { $0.path.kind == kind }
                    if !mine.isEmpty {
                        Section(title) {
                            ForEach(mine, id: \.path.id) { item in
                                let done = item.path.levels.reduce(0) { $0 + Int($1.done) }
                                let total = max(1, item.path.levels.reduce(0) { $0 + Int($1.total) })
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(item.path.title).bold()
                                    Text("Niveau \(item.path.levelReached) sur \(item.path.levels.count) · \(done) étape(s) faite(s) sur \(total)")
                                    ProgressView(value: Double(done), total: Double(total))
                                    ForEach(Array(item.path.levels.enumerated()), id: \.offset) { _, l in
                                        Text("• \(l.title) — \(levelText(l.state)) (\(l.done)/\(l.total))")
                                    }
                                    if let id = item.path.next {
                                        if let c = try? app.packs.content(country: item.country, id: id, now: app.clock.now()) {
                                            Button("Ouvrir : \(c.title)") { reading = (item.country, c) }.frame(minHeight: 44)
                                        } else {
                                            Text("La prochaine étape n'est pas encore validée par ses responsables.").font(.footnote)
                                        }
                                    } else {
                                        Text("Parcours terminé. Une révision vous sera proposée quand elle sera due.")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Apprendre")
        }
    }
}

/// This phone's identity, the mesh relay mode, the packs and the versions.
/// Nothing here leaves the phone.
struct ProfileView: View {
    let app: SentinelApp
    @State private var showQr = false
    @AppStorage("relayMode") private var relayMode = "active"

    var body: some View {
        List {
            Section("Mon identité") {
                VStack(alignment: .leading) {
                    Text("Empreinte de ce téléphone").bold()
                    Text(stride(from: 0, to: app.fingerprint.count, by: 4).map { i -> String in
                        let a = app.fingerprint.index(app.fingerprint.startIndex, offsetBy: i)
                        let b = app.fingerprint.index(a, offsetBy: min(4, app.fingerprint.count - i))
                        return String(app.fingerprint[a..<b])
                    }.joined(separator: " ")).font(.title3.monospaced())
                    Text("Comparez-la de vive voix avec vos proches pour être sûrs de vous écrire à la bonne personne.").font(.footnote)
                }
                Button(showQr ? "Cacher ma carte" : "Montrer ma carte (code QR)") { showQr.toggle() }.frame(minHeight: 44)
                if showQr, let card = try? app.myCard() { QRView(text: card.base64EncodedString()) }
            }
            Section("Réseau maillé") {
                Picker("Relais", selection: $relayMode) {
                    Text("Actif").tag("active")
                    Text("Économie").tag("eco")
                    Text("Coupé").tag("off")
                }
                .pickerStyle(.segmented)
                .onChange(of: relayMode) { _, m in try? app.mesh.setRelayMode(m) }
                Text("« Actif » relaie tous les messages du réseau maillé ; « Économie » ne relaie que les alertes, les SOS et les messages familiaux ; « Coupé » ne relaie plus que les alertes et les SOS, qui passent toujours.").font(.footnote)
            }
            Section("Paquets pays installés") {
                if app.packContents.installed.isEmpty { Text("Aucun paquet installé.") }
                ForEach(app.packContents.installed, id: \.country) { p in
                    Text("\(p.country) — version \(p.version) du \(Date(timeIntervalSince1970: TimeInterval(p.updatedAt)).formatted(date: .long, time: .omitted))")
                }
            }
            Section("À propos") {
                Text("Cœur SENTINEL \(coreVersion())")
                Text("Vos messages, votre plan familial et vos contacts restent chiffrés sur ce téléphone. SENTINEL ne suit pas vos déplacements.")
            }
        }
        .navigationTitle("Profil et réglages")
        .onAppear { try? app.mesh.setRelayMode(relayMode) }
    }
}
