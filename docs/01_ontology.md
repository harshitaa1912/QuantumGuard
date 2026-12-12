# Ontology

The ontology contains 8 domain classes and 8 core relations.
The 2015-01-11 STAC N3 vocabulary is vendored and loaded into the RDF graph;
QuantumGuard's algorithm classes align to STAC classes through `rdfs:subClassOf`
and `skos:closeMatch`. STAC provides the generic algorithm taxonomy, while the
application, device, protocol, threat, benchmark, and migration domain is extended
locally. This is vocabulary reuse/alignment, not a claim that the entire QuantumGuard
model is an existing STAC ontology.
