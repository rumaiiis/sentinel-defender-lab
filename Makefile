.PHONY: test lint validate clean

test:
	pytest tests/ -v

lint:
	python3 -m py_compile tests/test_analytics_rules.py
	python3 -m py_compile tests/test_hunting_queries.py
	python3 -m py_compile tests/test_infra.py
	python3 -m py_compile tests/test_playbooks.py

validate:
	@echo "Checking YAML syntax in analytics-rules..."
	@python3 -c "import yaml, glob; [yaml.safe_load(open(f)) for f in glob.glob('analytics-rules/*.yml')]"
	@echo "Checking YAML syntax in hunting/"
	@python3 -c "import yaml, glob; [yaml.safe_load(open(f)) for f in glob.glob('hunting/*.yml')]"
	@echo "All YAML valid."

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache

docker:
	docker build -t rumaiiis/sentinel-defender-lab .
