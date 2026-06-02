.PHONY: demo test check clean

demo:
	PYTHONPATH=src python -m mssp_threat_model --outdir reports

test:
	PYTHONPATH=src python -m unittest discover -s tests -v

check:
	python -m compileall src tests
	PYTHONPATH=src python -m unittest discover -s tests -v

clean:
	rm -f reports/mssp_threat_model_report.md reports/mssp_threat_model_report.json
	rm -rf diagrams/generated
